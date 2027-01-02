package app.sealed.mobile;

import static android.opengl.EGL14.*;
import static android.opengl.GLES20.*;

import android.graphics.SurfaceTexture;
import android.media.MediaCodecInfo;
import android.opengl.EGLConfig;
import android.opengl.EGLContext;
import android.opengl.EGLDisplay;
import android.opengl.EGLExt;
import android.opengl.EGLSurface;
import android.opengl.GLES11Ext;
import android.os.Handler;
import android.os.Looper;
import android.view.Surface;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.FloatBuffer;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Synthetic input only. Read a single GPU sample per output to distinguish
 * a real decoded picture from a presentation callback on a black surface. */
public final class AvcSurfaceTrial implements AutoCloseable {
    private static final int W = 320, H = 240, COUNT = 6;
    private static final int OES = GLES11Ext.GL_TEXTURE_EXTERNAL_OES;
    private final EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    private EGLContext context = EGL_NO_CONTEXT;
    private EGLSurface probe = EGL_NO_SURFACE, source = EGL_NO_SURFACE;
    private final EGLConfig[] config = new EGLConfig[1];
    private final int[] texture = new int[1];
    private final ByteBuffer pixel = ByteBuffer.allocateDirect(4);
    private final Semaphore frames = new Semaphore(0);
    private SurfaceTexture image;
    private Surface sink;
    private int count;

    private static void require(boolean ok, String step) {
        if (!ok) throw new IllegalStateException("AVC " + step);
    }

    private static int shader(int kind, String text) {
        int shader = glCreateShader(kind);
        glShaderSource(shader, text);
        glCompileShader(shader);
        int[] ok = new int[1];
        glGetShaderiv(shader, GL_COMPILE_STATUS, ok, 0);
        require(ok[0] == GL_TRUE, "shader");
        return shader;
    }

    private void current(EGLSurface surface) {
        require(surface != EGL_NO_SURFACE &&
            eglMakeCurrent(display, surface, surface, context), "make current");
    }

    private void setup() {
        int[] n = new int[2];
        require(eglInitialize(display, n, 0, n, 1), "initialize");
        int[] attr = { EGL_SURFACE_TYPE, EGL_WINDOW_BIT | EGL_PBUFFER_BIT,
            EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
            EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, 0x3142 /* recordable */, 1, EGL_NONE };
        require(eglChooseConfig(display, attr, 0, config, 0, 1, n, 0) && n[0] > 0, "config");
        context = eglCreateContext(display, config[0], EGL_NO_CONTEXT,
            new int[]{EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE}, 0);
        require(context != EGL_NO_CONTEXT, "context");
        probe = eglCreatePbufferSurface(display, config[0],
            new int[]{EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE}, 0);
        current(probe);
        glGenTextures(1, texture, 0);
        glBindTexture(OES, texture[0]);
        glTexParameteri(OES, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(OES, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexParameteri(OES, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(OES, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        image = new SurfaceTexture(texture[0]);
        image.setOnFrameAvailableListener(x -> frames.release(), new Handler(Looper.getMainLooper()));
        sink = new Surface(image);
        int program = glCreateProgram();
        glAttachShader(program, shader(GL_VERTEX_SHADER,
            "attribute vec2 p; void main(){gl_Position=vec4(p,0.,1.);}"));
        glAttachShader(program, shader(GL_FRAGMENT_SHADER,
            "#extension GL_OES_EGL_image_external : require\n" +
            "precision mediump float; uniform samplerExternalOES s;" +
            "void main(){gl_FragColor=texture2D(s,vec2(0.5));}"));
        glBindAttribLocation(program, 0, "p");
        glLinkProgram(program);
        glGetProgramiv(program, GL_LINK_STATUS, n, 0);
        require(n[0] == GL_TRUE, "program");
        glUseProgram(program);
        glUniform1i(glGetUniformLocation(program, "s"), 0);
        // Store the triangle in a VBO so Java memory lifetime is irrelevant.
        FloatBuffer vertices = ByteBuffer.allocateDirect(24).order(ByteOrder.nativeOrder()).asFloatBuffer();
        vertices.put(new float[]{-1,-1, 3,-1, -1,3}).rewind();
        glGenBuffers(1, n, 0);
        glBindBuffer(GL_ARRAY_BUFFER, n[0]);
        glBufferData(GL_ARRAY_BUFFER, 24, vertices, GL_STATIC_DRAW);
        glEnableVertexAttribArray(0);
        glVertexAttribPointer(0, 2, GL_FLOAT, false, 0, 0);
        require(glGetError() == GL_NO_ERROR, "geometry");
    }

    private static long pts(int i) { return 1000000L + i * 33333L; }

    private void sample(long stamp) throws InterruptedException {
        require(stamp == pts(count) && count < COUNT, "decoded order");
        require(frames.tryAcquire(2, TimeUnit.SECONDS), "surface timeout");
        current(probe);
        image.updateTexImage();
        require(image.getTimestamp() == stamp * 1000L, "texture timestamp");
        glViewport(0, 0, 1, 1);
        glClearColor(0.5f, 0.5f, 0.5f, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        glDrawArrays(GL_TRIANGLES, 0, 3);
        glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, pixel);
        require(glGetError() == GL_NO_ERROR, "pixel");
        for (int c = 0; c < 3; ++c) {
            int v = pixel.get(c) & 255;
            require(count % 2 == 0 ? v < 64 : v > 191, "decoded marker");
        }
        count++;
    }

    private void detachProducer() {
        if (source == EGL_NO_SURFACE) return;
        current(probe);
        eglDestroySurface(display, source);
        source = EGL_NO_SURFACE;
    }

    private static String label(MediaCodecInfo i) {
        return i.getName() + (i.isHardwareAccelerated() ? "-hw" : "-sw");
    }

    public static String run() throws Exception {
        MediaCodecInfo enc = SurfaceAvc.select(W, H, true, false);
        MediaCodecInfo dec = SurfaceAvc.select(W, H, false, false);
        if (enc == null || dec == null) return "unavailable-" + (enc == null ? "encode" : "decode");
        try (AvcSurfaceTrial t = new AvcSurfaceTrial()) {
            t.setup();
            try (SurfaceAvc pair = new SurfaceAvc(W, H, t.sink, enc, dec)) {
                t.source = eglCreateWindowSurface(t.display, t.config[0], pair.input,
                    new int[]{EGL_NONE}, 0);
                try {
                    for (int i = 0; i < COUNT; ++i) {
                        t.current(t.source);
                        glViewport(0, 0, W, H);
                        float level = i % 2;
                        glClearColor(level, level, level, 1);
                        glClear(GL_COLOR_BUFFER_BIT);
                        require(EGLExt.eglPresentationTimeANDROID(t.display, t.source, pts(i)*1000L),
                            "input timestamp");
                        require(eglSwapBuffers(t.display, t.source), "swap");
                        pair.drain(false, t::sample);
                    }
                    pair.drain(true, t::sample);
                    require(t.count == COUNT, "frame count");
                } finally { t.detachProducer(); }
            }
            return "frames-" + t.count + " " + label(enc) + " " + label(dec);
        }
    }

    @Override public void close() {
        if (sink != null) sink.release();
        if (image != null) image.release();
        eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        if (source != EGL_NO_SURFACE) eglDestroySurface(display, source);
        if (probe != EGL_NO_SURFACE) eglDestroySurface(display, probe);
        if (context != EGL_NO_CONTEXT) eglDestroyContext(display, context);
        eglTerminate(display);
        eglReleaseThread();
    }
}
