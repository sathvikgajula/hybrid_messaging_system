package app.sealed.mobile;

import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.os.SystemClock;
import android.view.Surface;
import java.io.IOException;
import java.nio.ByteBuffer;

/** API 29+ RES adapter. Producer writes to input, decoder renders to a borrowed
 * Surface (e.g. a live SurfaceView holder). Only compressed AVC crosses the
 * codec boundary. One owner thread. Destroy before the holder disappears. */
final class SurfaceAvc implements AutoCloseable {
    static final String AVC = MediaFormat.MIMETYPE_VIDEO_AVC;
    private final MediaCodec encoder;
    private final MediaCodecInfo receiver;
    private MediaCodec decoder;
    final Surface input;
    private final Surface target;
    private final MediaCodec.BufferInfo incoming = new MediaCodec.BufferInfo();
    private final MediaCodec.BufferInfo outgoing = new MediaCodec.BufferInfo();
    private final long timeout = SystemClock.elapsedRealtime() + 15_000;
    private boolean ended, closed;
    private long sent = -1, shown = -1;

    interface Display {
        void present(long ptsUs) throws InterruptedException;
    }

    static MediaFormat format(int w, int h, boolean encode) {
        MediaFormat f = MediaFormat.createVideoFormat(AVC, w, h);
        if (encode) {
            f.setInteger(MediaFormat.KEY_COLOR_FORMAT,
                MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            f.setInteger(MediaFormat.KEY_BIT_RATE, 600_000);
            f.setInteger(MediaFormat.KEY_FRAME_RATE, 30);
            f.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1);
            f.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0);
            f.setInteger(MediaFormat.KEY_PROFILE,
                MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
        }
        return f;
    }

    static MediaCodecInfo select(int w, int h, boolean encode, boolean hardwareOnly) {
        MediaFormat f = format(w, h, encode);
        MediaCodecInfo software = null;
        for (MediaCodecInfo info : new MediaCodecList(MediaCodecList.REGULAR_CODECS).getCodecInfos()) {
            if (info.isEncoder() != encode || info.isAlias()) continue;
            for (String type : info.getSupportedTypes()) {
                if (!type.equalsIgnoreCase(AVC)) continue;
                MediaCodecInfo.CodecCapabilities caps = info.getCapabilitiesForType(type);
                if (!caps.isFormatSupported(f)) continue;
                if (info.isHardwareAccelerated()) return info;
                if (software == null && info.isSoftwareOnly()) software = info;
            }
        }
        return hardwareOnly ? null : software;
    }

    SurfaceAvc(int w, int h, Surface sink, MediaCodecInfo enc, MediaCodecInfo dec)
            throws IOException {
        if (!sink.isValid() || enc == null || dec == null) throw new IllegalArgumentException();
        receiver = dec;
        target = sink;
        encoder = MediaCodec.createByCodecName(enc.getName());
        Surface surface = null;
        try {
            encoder.configure(format(w, h, true), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            surface = encoder.createInputSurface();
            encoder.start();
            input = surface;
        } catch (RuntimeException failure) {
            if (surface != null) surface.release();
            encoder.release();
            throw failure;
        }
    }

    private void check() {
        if (closed || !target.isValid() || SystemClock.elapsedRealtime() >= timeout)
            throw new IllegalStateException("AVC surface lost or trial timeout");
    }

    private void display(Display listener, long waitUs) throws InterruptedException {
        check();
        if (decoder == null || ended) return;
        int id = decoder.dequeueOutputBuffer(incoming, waitUs);
        if (id < 0) return;
        boolean picture = incoming.size > 0 &&
            (incoming.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0;
        long pts = incoming.presentationTimeUs;
        ended = (incoming.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
        if (picture && (pts <= shown || pts > sent)) {
            decoder.releaseOutputBuffer(id, false);
            throw new IllegalStateException("late or unsubmitted AVC output");
        }
        if (picture) {
            decoder.releaseOutputBuffer(id, pts * 1000L);
            shown = pts;
            listener.present(pts);
        } else {
            decoder.releaseOutputBuffer(id, false);
        }
    }

    // A local codec loopback. The consumer sees only the encoded access unit
    // and its PTS. Decoder receives SPS/PPS once through the output format.
    private void deliver(ByteBuffer bytes, int size, long pts, boolean eos, Display listener)
            throws InterruptedException {
        if (decoder == null || (size > 0 && pts <= sent))
            throw new IllegalStateException("AVC format or order");
        int id;
        while ((id = decoder.dequeueInputBuffer(5000)) < 0) display(listener, 1000);
        if (size > 0) {
            ByteBuffer dst = decoder.getInputBuffer(id);
            if (dst == null || dst.remaining() < size || bytes == null || bytes.remaining() != size)
                throw new IllegalStateException("AVC input extent");
            dst.put(bytes);
            sent = pts;
        }
        decoder.queueInputBuffer(id, 0, size, pts, eos ? MediaCodec.BUFFER_FLAG_END_OF_STREAM : 0);
        display(listener, 0);
    }

    void drain(boolean finish, Display listener) throws IOException, InterruptedException {
        check();
        if (finish) encoder.signalEndOfInputStream();
        for (;;) {
            check();
            int id = encoder.dequeueOutputBuffer(outgoing, finish ? 5000 : 0);
            if (id == MediaCodec.INFO_TRY_AGAIN_LATER) {
                display(listener, 0);
                if (!finish) return;
            } else if (id == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                if (decoder != null) throw new IllegalStateException("unexpected AVC format change");
                MediaFormat f = encoder.getOutputFormat();
                if (f.getByteBuffer("csd-0") == null) throw new IllegalStateException("no AVC headers");
                decoder = MediaCodec.createByCodecName(receiver.getName());
                // Output was negotiated with an encoder. Strip encoder-only settings.
                MediaFormat decode = format(f.getInteger(MediaFormat.KEY_WIDTH),
                                            f.getInteger(MediaFormat.KEY_HEIGHT), false);
                for (String key : new String[]{"csd-0", "csd-1"}) {
                    ByteBuffer csd = f.getByteBuffer(key);
                    if (csd != null) decode.setByteBuffer(key, csd.duplicate());
                }
                decoder.configure(decode, target, null, 0);
                decoder.start();
            } else if (id >= 0) {
                boolean eos = (outgoing.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
                try {
                    if ((outgoing.flags & MediaCodec.BUFFER_FLAG_PARTIAL_FRAME) != 0)
                        throw new IllegalStateException("partial AVC output");
                    if ((outgoing.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0 &&
                            (outgoing.size > 0 || eos))
                        deliver(encoder.getOutputBuffer(id), outgoing.size,
                                outgoing.presentationTimeUs, eos, listener);
                } finally {
                    encoder.releaseOutputBuffer(id, false);
                }
                if (eos) {
                    while (!ended) display(listener, 5000);
                    return;
                }
            }
        }
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        try {
            if (decoder != null) decoder.release();
        } finally {
            try { encoder.release(); }
            finally { input.release(); }
        }
    }
}
