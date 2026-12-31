// Offline consistency checks for these specific observations, independent of the C++ summaries.
// This does not authenticate the machine, the runner or the original observations.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = file => readFileSync(new URL(file, import.meta.url), "utf8").trim();
function csv(name) {
  const [header, ...lines] = read(name + ".csv").split("\n");
  const keys = header.split(",");
  return lines.map(line => {
    const fields = line.split(",");
    assert.equal(fields.length, keys.length, name);
    assert(fields.every(x => x.length), name);
    return Object.fromEntries(keys.map((k,i) => [k, fields[i]]));
  });
}
function exact(rows, key, expected) {
  assert.deepEqual(rows.map(x => x[key]).sort(), [...expected].sort(), key);
}
const tests = csv("tests");
const counts = {baseline:86, red:1, "red-ack":1, status:17, "release-all":89, "san-all":87, mls:3, res:2};
assert.equal(tests.length, Object.values(counts).reduce((s,x) => s+x));
for (const [suite,count] of Object.entries(counts)) {
  const rows = tests.filter(row => row.suite === suite);
  assert.equal(rows.length, count);
  assert.equal(new Set(rows.map(row => row.case)).size, count);
  const control = suite === "red" || suite === "red-ack";
  if (control) assert.equal(rows[0].case, "cross-client-offline-retry");
  for (const row of rows) {
    assert.equal(row.result, control ? "Failed" : row.case === "media-codec-only" ? "Skipped" : "Passed");
    assert(Number.isFinite(+row.seconds) && +row.seconds >= 0);
  }
  if (suite === "baseline" || suite.endsWith("-all")) assert(rows.some(x => x.result === "Skipped"));
  if (suite === "status" || suite === "baseline" || suite.endsWith("-all")) {
    exact(rows.filter(x => x.case.startsWith("cross-client-lost-reply-")), "case",
      ["retry-h2","retry-h3","cancel-h2","cancel-h3"].map(x => "cross-client-lost-reply-" + x));
  }
}

const summary = csv("pooled").filter(x => x.suite === "multiproc_pooled_5k");
const raw = csv("mixed");
exact(summary, "scale_or_workers", ["1","4","8"]);
assert.equal(raw.length, 2080);
for (const row of summary) {
  const n = +row.scale_or_workers;
  const batch = raw.filter(x => +x.workers === n);
  assert.equal(+row.samples, 160*n);
  assert.equal(batch.length, +row.samples);
  const ordered = batch.map(x => +x.ms).sort((a,b) => a-b);
  assert(ordered.every(x => x > 0 && Number.isFinite(x)));
  for (let worker = 0; worker < n; worker++) {
    const samples = batch.filter(x => +x.worker === worker);
    assert.equal(samples.length,160);
    samples.forEach((x,i) => {
      assert.equal(+x.operation_index,i);
      assert.equal(x.operation, ["put","get","get","receipt"][i%4]);
    });
  }
  const mid = ordered.length / 2;
  const near = (x,y) => assert(Math.abs(x-y) <= 0.000050001);
  near(+row.p50_ms, (ordered[mid-1] + ordered[mid])/2);
  near(+row.p95_ms, ordered[Math.ceil(0.95 * ordered.length)-1]);
  near(+row.mean_ms, ordered.reduce((a,b) => a+b) / ordered.length);
  assert.match(row.note, /^errors=0;/);
  const wall = +row.note.match(/wall=([.0-9]+)ms$/)[1];
  assert(Math.abs(+row.samples*1000 / +row.ops_per_s - wall) < 0.01);
}

const shift = csv("renewal");
assert.equal(shift.length,120);
shift.forEach((row,i) => {
  assert.equal(+row.sequence,i+1);
  assert.equal(+row.ttl_s,300);
  assert.equal(+row.interval_s,240);
});
const groups = csv("groups");
assert.equal(groups.length,16);
for (let i = 1; i <= 4; i++)
  exact(groups.filter(r => +r.trial === i), "leaves", ["32","100","500","1000"]);
exact(csv("resources"), "leaves", ["32","100","500","1000"]);
const playout = csv("audio-matrix");
assert.equal(playout.length,64);
assert.equal(new Set(playout.map(r => [r.rtt_ms,r.jitter_max_ms,r.drop_pct].join(","))).size,64);
for (const r of playout) {
  assert.equal(+r.sent,400);
  assert.equal(+r.played + +r.late + +r.dropped,400);
  assert.equal(+r.played + +r.fec_attempts + +r.plc,400);
  assert(+r.max_queue <= 8);
  if (!+r.jitter_max_ms && !+r.drop_pct) assert.equal(+r.played,400);
}
const voices = read("matrix.txt").split("\n").filter(x => x.startsWith("virtual "))
  .map(line => Object.fromEntries(line.split(" ").slice(1).map(x => x.split("="))));
assert.equal(voices.length,8);
for (const n of [2,6,25,50]) {
  const rows = voices.filter(r => +r.slots === n);
  exact(rows, "loss_pct", ["0","2"]);
  for (const r of rows) assert.equal(+r.decoded + +r.plc,250*n*Math.min(4,n-1));
}
const caps = csv("capacity");
assert.equal(caps.length,12);
for (const policy of ["fifo","split","adaptive"]) {
  const rows = caps.filter(r => r.policy === policy);
  exact(rows,"segment",["0","1","2","3"]);
  for (const r of rows) assert.equal(+r.capacity_kbps,[10000,500,250,5000][+r.segment]);
  if (policy === "adaptive") for (const r of rows) {
    assert(+r.run_bulk_max_gap_ms <= 160 && +r.bulk_completed_in_segment_bytes > 0);
    assert.equal(+r.voice_drop_or_gt100ms,0);
  }
}
const ci = JSON.parse(read("ci-evidence.json"));
assert.equal(ci.head,"7b9087302530665f2b22a49f6775e02de93486b0");
assert.equal(ci.run,52490548306);
assert.equal(ci.macos_attempts.length,9);
ci.macos_attempts.forEach((job,i) => {
  assert.deepEqual([job.attempt,job.conclusion,job.runner_id,job.steps],[i+1,"cancelled",0,0]);
});
exact(ci.recovery_reports,"profile",["product","native","san","netem"]);
for (const r of ci.recovery_reports) {
  assert.equal(r.commit,ci.test_merge);
  assert.equal(+r.attempt,1);
  exact(r.protocols,"protocol",["h2","h3"]);
  for (const p of r.protocols) {
    assert(p.pin_matched && p.identity_matched);
    assert.equal(p.budgetMs,r.profile === "netem" ? 10000 : 750);
    assert(p.recoveryNs > 0 && p.recoveryNs < p.budgetMs * 1e6);
  }
  if (r.profile === "netem") {
    assert.equal(r.loss.percent,2);
    assert.equal(r.loss.drops,r.loss.after.dropped-r.loss.before.dropped);
    assert(r.loss.drops > 0);
  }
}
console.log("Verified CTest inventory, pooled latencies, renewals, group and audio coverage, capacity and CI summary.");
