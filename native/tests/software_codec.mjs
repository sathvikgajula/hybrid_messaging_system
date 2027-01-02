// Synthetic source and external software codec only. No application dependency.
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const [helper, ffmpeg] = process.argv.slice(2);
assert(helper && ffmpeg && process.argv.length === 4);
function run(binary, args, input) {
  const result = spawnSync(binary, args, {input, timeout: 60000, maxBuffer: 160 * 1024 * 1024});
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr.toString().slice(-2048));
  return result;
}
const width = 1280, height = 720, count = 90, stride = width * height;
const y = Buffer.alloc(stride * count);
for (let i = 0; i < count; ++i) {
  const frame = y.subarray(i * stride, (i + 1) * stride);
  for (let row = 0; row < height; ++row) {
    for (let col = 0; col < width; col += 16)
      frame.fill(32 + ((col + row + i * 7) % 192), row * width + col, row * width + col + 16);
    if (row < 32) for (let bit = 0; bit < 8; ++bit) {
      const start = row * width + bit * 32;
      frame.fill((i >> bit) & 1 ? 230 : 16, start, start + 32);
    }
  }
}
const common = ['-nostdin','-loglevel','error','-xerror','-threads','1','-protocol_whitelist','pipe'];
const encoded = run(ffmpeg, [...common, '-f','rawvideo','-pix_fmt','gray','-video_size','1280x720',
  '-framerate','30','-i','pipe:0','-threads','1','-pix_fmt','yuv420p','-c:v','libx264',
  '-preset','ultrafast','-tune','zerolatency','-x264-params','aud=1:keyint=1:repeat-headers=1',
  '-f','h264','pipe:1'], y).stdout;
const marker = Buffer.from([0,0,0,1,9]), offsets = [];
for (let p = encoded.indexOf(marker); p >= 0; p = encoded.indexOf(marker, p + marker.length))
  offsets.push(p);
assert.equal(offsets.length,count);
assert.equal(offsets[0],0);
const framed = Buffer.concat(offsets.flatMap((pos,i) => {
  const frame = encoded.subarray(pos, offsets[i+1]);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(frame.length);
  return [len,frame];
}));
const roundtrip = run(helper, [], framed);
assert(roundtrip.stdout.equals(encoded));
const trace = roundtrip.stderr.toString().trim();
assert.match(trace,/^frames=90 epochs=3 reordered=90 repaired=90 packets=[0-9]+$/);
const pixels = run(ffmpeg,[...common,'-f','h264','-i','pipe:0','-threads','1','-pix_fmt','gray',
  '-f','rawvideo','pipe:1'],roundtrip.stdout).stdout;
assert.equal(pixels.length, count * stride);
for (let i = 0; i < count; ++i) {
  let id = 0;
  for (let b = 0; b < 8; ++b)
    if (pixels[i * stride + width * 16 + b * 32 + 16] > 128) id |= 1 << b;
  assert.equal(id, i);
}
console.log('PASS software H.264 SFrame 1280x720 decoded=90 ' + trace);
