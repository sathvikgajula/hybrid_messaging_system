const progress = document.querySelector('#progress');
const details = document.querySelector('#details');
const frame = document.querySelector('iframe');
const rows = document.querySelector('tbody');
const pause = ms => new Promise(done=>setTimeout(done,ms));
const nextFrame = () => new Promise(done=>requestAnimationFrame(done));
async function check(view,theme,state) {
  progress.textContent = 'Checking ' + [view,theme,state].join(' ');
  await new Promise((resolve,reject)=>{
    frame.onload=resolve;
    frame.onerror=reject;
    frame.src='fixture.html?explore=a&theme='+theme+'&view='+view;
  });
  const doc = frame.contentDocument;
  const win = frame.contentWindow;
  const fingerprint = {conversations:'Conversation history',calls:'Calls',contacts:'Contacts',recovery:'Recovery',settings:'Settings'};
  for (let i=0;i<100&&!doc.querySelector('button[aria-label="Lock Vault"]');i++) await pause(40);
  if(!doc.querySelector('button[aria-label="Lock Vault"]') || doc.documentElement.dataset.theme!==theme) throw Error('fixture or theme failed to load');
  await doc.fonts.ready;
  await nextFrame();await nextFrame();
  if (view==='conversations') {
    const region = doc.querySelector('[aria-label="Conversation history"]');
    const first = doc.querySelector('[data-index="0"]');
    if(!first || !region || !region.innerText.includes('Acknowledged')) throw Error('missing synthetic history');
    if(first.getBoundingClientRect().top<region.getBoundingClientRect().top-1) throw Error('first row behind header');
    if(state.startsWith('inspector')){
      const toggle=doc.querySelector('button[aria-label="Toggle peer inspector"]');
      toggle.click();
      await nextFrame();await nextFrame();
      if (toggle.getAttribute('aria-pressed')!=='true' && toggle.getAttribute('aria-checked')!=='true') throw Error('inspector not open');
    }
  } else if(!doc.querySelector('main').innerText.includes(fingerprint[view])) throw Error('missing expected view '+view);
  await pause(185);
  if (view === 'conversations') {
    const h=doc.querySelector('section header'), name=h.querySelector('h2').getBoundingClientRect(),
      trust=h.querySelector('button').getBoundingClientRect(), phone=h.querySelector('[aria-label="Start audio call"]').getBoundingClientRect();
    if (name.width<12 || trust.right>phone.left+1 || trust.bottom>h.getBoundingClientRect().bottom+1) throw Error("obscured contact name or overlapping controls");
    if(doc.querySelector('[aria-label="Conversation history"]').tabIndex!==0) throw Error('history not keyboard accessible');
  }
  const result = await win.axe.run(doc,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}});
  const root = doc.documentElement;
  const delta=root.scrollWidth-root.clientWidth;
  const labels=[...doc.querySelectorAll('span')].filter(e=>['Acknowledged','Not queued'].includes(e.innerText));
  const clipped=labels.filter(e=>e.scrollWidth>e.clientWidth+1 || e.getBoundingClientRect().right>root.clientWidth+1);
  const row=rows.insertRow();
  for(const val of [view,theme,state+" "+frame.width+"x"+frame.height,result.violations.length,result.incomplete.length,delta,labels.length+' checked, '+clipped.length+' clipped'])row.insertCell().innerText=val;
  for(const failure of result.violations)details.textContent += JSON.stringify({view,theme,rule:failure.id,impact:failure.impact,nodes:failure.nodes.map(n=>[n.target,n.failureSummary])})+'\n';
  if(result.incomplete.length) for (const v of result.incomplete) {if(details.textContent.includes(v.id))continue;
    const sample = v.nodes.map(n=>({target:n.target,reason:n.failureSummary,markup:n.html.slice(0,270)}));
    details.textContent+=JSON.stringify({view,theme,state,rule:v.id,sample})+'\n';
  }
  return result.violations.length+Number(delta>2)+clipped.length;
}
(async()=>{
let failed=0;
for(const theme of ['dark','light']){
  for(const view of ['conversations','calls','contacts','recovery','settings']){
    failed+=await check(view,theme,'default');
    if(view==='conversations')failed+=await check(view,theme,'inspector');
  }
}
for(const [width,height] of [[900,600],[1440,900],[1920,1080]]) {frame.width=width; frame.height=height; for(const theme of ['light','dark']) for (const state of ['default','inspector']) failed+=await check('conversations',theme,state);}
progress.textContent='Finished '+rows.rows.length+' cases, '+failed+' findings. axe-core '+frame.contentWindow.axe.version;
})().catch(e=>{progress.textContent='Stopped '+progress.textContent+' '+e.message});
