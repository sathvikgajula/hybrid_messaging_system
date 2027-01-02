// Verify published summaries without rerunning a time-sensitive benchmark.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

function read(file,digest,kind,workers,count) {
  const raw = readFileSync(new URL(file,import.meta.url));
  assert.equal(createHash('sha256').update(raw).digest('hex'),digest);
  const lines=raw.toString('ascii').trimEnd().split('\n');
  assert.equal(lines.length,count);
  return lines.map(line=>{
    const [name,...fields]=line.split(' ');
    assert.equal(name,kind);
    const row={};
    for(const field of fields){
      const [,key,value]=/^([a-z0-9_]+)=([0-9]+(?:[.][0-9]+)?)$/.exec(field);
      assert(!Object.hasOwn(row,key));
      row[key]=Number(value);
      assert(Number.isFinite(row[key]));
    }
    const paced=kind==='active';
    assert.equal(row.paced,+paced);
    assert.equal(row.slots,50);
    assert.equal(row.workers,workers);
    assert.equal(row.ticks,250);
    assert(row.loss_pct===0||(!paced&&row.loss_pct===2));
    assert.equal(row.plc,row.loss_pct===2?1000:0);
    assert.equal(row.suspended,paced?22500:undefined);
    assert.equal(row.decoded+row.plc+(row.suspended||0),50000);
    const delays=['p50','p90','p95','p99','max'].map(k=>row['work_'+k+'_ms']);
    assert(delays.every(n=>n>0));
    assert.deepEqual(delays,delays.slice().sort((a,b)=>a-b));
    assert(row.rotate_tick_ms>0&&row.rotate_tick_ms<=row.work_max_ms);
    for(const n of [row.over_20ms,row.ge_12ms,...(paced?[row.late_ticks]:[])])
      assert(Number.isInteger(n)&&n>=0&&n<=row.ticks);
    assert(row.ge_12ms>=row.over_20ms);
    assert.equal(row.ge_12ms>0,row.work_max_ms>=12);
    assert.equal(row.over_20ms>0,row.work_max_ms>20);
    return row;
  });
}

const local=read('opus-active.txt','387fcf926100fdb8e14775ccffab8dc15833759b17168b5f61dd83791b68f62e','active',8,30);
const paced=read('hosted-active.txt','df2ed3def13e340ef9248d186f41526228c0c617a8473270a271df6312e1d174','active',4,30);
const full=read('hosted-full.txt','03c8ed32bc5c2f5d9d42602df8223cb8c3bb22cd53d3604b95cab6685bf95b94','pool',4,60);

function summarize(mode,rows) {
  assert.deepEqual(rows.map(r=>r.run),Array.from({length:30},(_,i)=>i+1));
  const sum=key=>rows.reduce((s,r)=>s+r[key],0);
  const misses=[sum('ge_12ms'),sum('over_20ms'),rows[0].paced?sum('late_ticks'):null];
  assert.deepEqual(misses,mode==='local'?[5561,2924,5885]:[0,0,rows[0].paced?0:null]);
  const medians=['p50','p90','p95','p99'].map(k=>{
    const values=rows.map(r=>r['work_'+k+'_ms']).sort((a,b)=>a-b);
    return Number(((values[14]+values[15])/2).toFixed(5));
  });
  console.log(JSON.stringify({mode,runs:rows.length,ticks:sum('ticks'),medians,
    maximum:Math.max(...rows.map(r=>r.work_max_ms)),misses}));
}
summarize('local',local);
summarize('paced',paced);
summarize('full',full.filter(r=>r.loss_pct===0));
summarize('loss',full.filter(r=>r.loss_pct===2));
