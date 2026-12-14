const groups = [
  ['vault','保险库',['unlock','home','platform']],
  ['accounts','多账号',['detail','add-account','autofill']],
  ['fields','添加更多',['field-menu','security-question','field-groups']],
  ['setup','首次使用',['welcome','create-identity','create-password','create-emergency']],
  ['logins','登录信息',['add-item','generator','blocked']],
  ['direct','设备同步',['sync','sync-p2p','sync-pair']],
  ['hub','自建中心',['sync-nas-setup','sync-nas','gap']],
  ['security','身份安全',['profiles','identity-settings','privacy']]
];
const titles = {
  'field-menu':'添加更多','security-question':'安全问题','field-groups':'分组查看',
  unlock:'解锁保险库',home:'保险库首页',platform:'同平台多账号',detail:'账号详情','add-account':'添加同平台账号',welcome:'欢迎使用',
  'create-identity':'创建身份','create-password':'设置主密码','create-emergency':'离线应急卡',
  'add-item':'添加登录信息',generator:'密码生成器',autofill:'自动填充',blocked:'拦截相似域名',
  sync:'同步概览','sync-p2p':'设备直连','sync-pair':'面对面配对','sync-nas-setup':'绑定群晖',
  'sync-nas':'群晖同步',gap:'历史缺口',profiles:'切换身份','identity-settings':'身份与安全',
  privacy:'后台隐私遮挡',recovery:'从备份恢复',fingerprint:'核对指纹',mismatch:'配对已暂停',
  'change-password':'修改主密码',devices:'已授权设备',finished:'填充完成',conflict:'并发修改'
};
const board=document.querySelector('#board');
const toolbar=document.querySelector('#toolbar');
const params=new URLSearchParams(location.search);
const standalone=Object.hasOwn(screens,params.get('screen'))||groups.some(([, ,pages])=>pages.includes(params.get('screen')));
let theme=params.get('theme')==='dark'?'dark':'light';
let groupIndex=0,focus=-1,devices=[];
document.documentElement.classList.toggle('standalone',standalone);
function renderToolbar() {
  document.documentElement.dataset.theme=theme;
  if(standalone)return;
  const signature=`<a class="signature" href="#vault"><i class="brand-mark" aria-hidden="true"></i>Keyfold<span>iOS 设计稿</span></a>`;
  const appearance=`<div class="appearance">${['light','dark'].map((v,i)=>btn('theme:'+v,icon(i?'moon':'sun',17,2),theme===v?'chosen':'',i?'深色':'浅色')).join('')}</div>`;
  toolbar.innerHTML=`${signature}
    <nav class="modes" aria-label="设计稿分组">${groups.map((g,i)=>btn('section:'+i,g[1],groupIndex===i?'chosen':'')).join('')}</nav>
    <div class="tools">${appearance}
    ${btn('spec',icon('palette',18)+'<span>设计规范</span>',groupIndex===-1?'spec-btn chosen':'spec-btn','设计规范')}</div>`;
}
function makeDevice(page) {
  const s=deviceState();
  s.page=page;
  if(['field-menu','security-question','field-groups'].includes(page))startFieldScene(s,page);
  if(page==='gap'||page==='conflict')current(s).mode=page;
  if(page==='sync-nas-setup') {current(s).endpoint='';current(s).mode='local'}
  if(page==='profiles'){s.page='home';s.sheet='profiles'}
  if(page==='create-password')s.pass=s.repeat='Fold-Demo-2026!';
  if(page==='add-account'){s.page='add-item';startAccount(s,true)}
  if(page==='add-item'||page==='generator')s.draft=demoDraft();
  return {s,el:document.createElement('article')};
}
function paint(d) {
  const {s,el}=d;
  const frame=el.querySelector('.phone');
  const withTabs=s.page!=='autofill'&&tabs.some(([page])=>page===s.page);
  frame.classList.toggle('with-tabs',withTabs);
  frame.dataset.page=s.page;
  frame.innerHTML=statusBar+`<div class="view">${screens[s.page](s)}</div>`+(withTabs?tabbar(s):'')+
    '<div class="indicator"></div><div class="overlay"></div><div class="toast" role="status"></div>';
  if(s.sheet)renderSheet(d);
  updateCaption(d);
}
function updateCaption({el,s}) {
  const label=el.querySelector('.caption strong');
  if(!label)return;
  if(s.sheet==='field-menu')label.textContent=titles['field-menu'];
  else if(s.sheet==='field-edit')label.textContent=fieldTypes[s.fieldDraft.type].name;
  else if(s.sheet==='field-group')label.textContent=s.editSection===-1?'新建组':'编辑组';
  else if(s.page==='detail'&&selected(s)?.sections.length>1)label.textContent=titles['field-groups'];
  else if(s.page==='add-item'&&s.editing)label.textContent='编辑账号';
  else label.textContent=(s.sheet==='profiles'?titles.profiles:s.adding&&s.page==='add-item'?titles['add-account']:titles[s.page])||s.page;
}
function display() {
  renderToolbar();
  board.replaceChildren();
  board.classList.toggle('focused',focus!==-1);
  board.classList.toggle('specs',groupIndex===-1);
  if(groupIndex===-1){board.innerHTML=specs();readSwatches();return}
  devices.forEach((d,i)=>{
    if(focus>=0 && focus!==i)return;
    const {el}=d;
    el.className='slot';
    if(!el.childNodes.length){
      el.innerHTML=`<div class="device-space"><div class="bezel"><div class="phone"></div></div></div>
        <button class="caption" type="button"><span>0${i+1}</span><strong></strong>${icon('expand',14)}</button>`;
      el.querySelector('.caption').onclick=()=>{
        focus=focus===i?-1:i;
        display();
      };
      installControls(d);
      paint(d);
    }
    el.querySelector('.caption').setAttribute('aria-label',focus<0?'单屏预览':'返回总览');
    board.append(el);
  });
  if(focus>=0)board.insertAdjacentHTML('beforeend',btn('overview',icon('back',16)+'返回总览','overview'));
  fit();
  const active=toolbar.querySelector('.modes .chosen');
  if(active)active.scrollIntoView({block:'nearest',inline:'nearest'});
}
function fit() {
  if(standalone||groupIndex<0)return;
  const n=focus===-1?devices.length:1;
  const width=board.clientWidth;
  const mobile=window.innerWidth<760;
  const gap=mobile?22:Math.min(n===4?42:74,width*.045);
  const scale=Math.max(.28,Math.min((width-(mobile?34:(n-1)*gap+86))/(424*(mobile?1:n)),
    (board.clientHeight-(mobile?49:76))/896,focus===-1?1:1.18));
  board.style.setProperty('--gap',gap+'px');
  board.style.setProperty('--zoom',scale);
  board.style.setProperty('--w',424*scale+'px');
  board.style.setProperty('--h',896*scale+'px');
}
function loadGroup() {
  const hash=location.hash.slice(1);
  const index=groups.findIndex(g=>g[0]===hash);
  groupIndex=!standalone&&hash==='spec'?-1:Math.max(index,0);
  const list=standalone?[params.get('screen')]:groupIndex<0?[]:groups[groupIndex][2];
  focus=-1;
  devices=list.map(makeDevice);
  display();
  board.scrollLeft=0;
  board.scrollTop=0;
}
toolbar.addEventListener('click',e=>{
  const [action,value]=(e.target.closest('[data-act]')?.dataset.act||'').split(':');
  if(action==='theme') {theme=value;renderToolbar();readSwatches()}
  if(action==='section'||action==='spec') {
    const hash=action==='spec'?'spec':groups[value][0];
    if(location.hash==='#'+hash)loadGroup();else location.hash=hash;
  }
});
board.addEventListener('click',e=>{
  if(e.target.closest('.overview')){focus=-1;display()}
});
window.addEventListener('keydown',e=>{
  if(e.key==='Escape'){
    const showing=devices.find(d=>d.s.sheet&&d.el.contains(document.activeElement)) ||
      devices.find(d=>d.el.isConnected&&d.s.sheet);
    if(showing)cancelFieldSheet(showing);
    else if(focus!==-1){focus=-1;display()}
    else if(groupIndex===-1)location.hash='vault';
  }
});
window.addEventListener('resize',fit);
window.addEventListener('hashchange',loadGroup);
loadGroup();

function specs() {
  const swatch=(name,label,use)=>`<div class="chip"><div style="background:var(--${name})"></div>
      <b>${label}</b><code data-token="${name}"></code><small>${use}</small></div>`;
  const themeSwatches=(mode,title,keys)=>`<div class="strip" data-theme="${mode}"><strong>${title}</strong>
    ${keys.map(key=>`<span><i style="background:var(--${key})"></i><code data-token="${key}"></code></span>`).join('')}</div>`;
  const roles=['brand','action','bg','card','ink','sub'];
  return `<div class="guidelines">
    <section class="brand-sample"><div><div class="eyebrow">KEYFOLD &nbsp; / &nbsp; iOS</div><h1>靛蓝 <span data-token="brand-base"></span></h1>
      <p>主色引导操作，青绿、琥珀和红色分别表示已核验、待核验和已阻断。每个状态都配有图标和文字。</p>
      </div>${brandArt()}</section>
    <section><div class="spec-title"><h2>品牌与界面</h2><small>同一列对应同一用途</small></div>
      <div class="palette-grid">
        <div class="strip strip-head"><b>外观</b>${['文字与图标','主按钮','页面背景','分组背景','主要文字','辅助文字'].map(k=>`<b>${k}</b>`).join('')}</div>
        ${themeSwatches('light','浅色',roles)}${themeSwatches('dark','深色',roles)}
      </div></section>
    <section><div class="spec-title"><h2>状态色</h2><small>随顶部外观切换</small></div>
      <div class="chips">${swatch('ok','已核验','本机验签通过或与可信设备完成核对')}${swatch('pending','待核验','群晖已同步，尚未独立核对版本记录')}${swatch('danger','已阻断','域名不符、指纹不一致或历史缺失')}</div></section>
    <div class="spec-cols"><section>
      <div class="spec-title"><h2>字体层级</h2><small>SF Pro · 苹方</small></div>
      ${group(`<div class="type-row"><h1>保险库</h1><small>34 pt · Bold</small></div>
      <div class="type-row"><h3>个人收藏</h3><small>19 pt · Semibold</small></div>
      <div class="type-row"><span>添加登录信息</span><small>17 pt · Regular</small></div>
      <div class="type-row"><small>上次修改于昨天 18:32</small><small>14 pt · Regular</small></div>
      <div class="type-row"><b class="otp-code">482 917</b><small>31 pt · Tabular</small></div>`)}
      </section>
      <section><div class="spec-title"><h2>尺寸与组件</h2><small>402 × 874 pt</small></div>
      <div class="group components">
        <div><span class="round blue">${icon('plus',26)}</span><small>图标按钮 44 × 44 pt</small></div>
        <div><span class="search">${icon('search',21,2.2)} 搜索平台或账号</span><small>搜索框 45 pt 高</small></div>
        <div><span class="primary">${icon('face',22)}解锁保险库</span><small>主按钮 54 pt 高</small></div>
        <div><span class="radius-sample"></span><small>左右边距 20 pt · 分组圆角 22 pt</small></div>
      </div></section></div>
    <footer><div>仅供交互评审。解锁、复制、填充和同步均为演示，请勿输入真实密码。</div>
      <a href="../../prototypes/01-ios-vault-and-unlock.html">对照原型 ${icon('arrow',15)}</a></footer>
    </div>`;
}
function readSwatches() {
  board.querySelectorAll('[data-token]').forEach(el=>{
    el.textContent=getComputedStyle(el).getPropertyValue('--'+el.dataset.token).trim().toUpperCase();
  });
}
