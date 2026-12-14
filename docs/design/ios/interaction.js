// All actions below simulate the UI. No authentication, clipboard, keychain,
// camera, network, filesystem or persistence APIs are used.
const field = (d,key)=>d.el.querySelector('[data-field="'+key+'"]');
function toast(d,text) {
  const host=d.el.querySelector('.toast');
  host.textContent=text;
  clearTimeout(d.toastTimer);
  d.toastTimer=setTimeout(()=>host.textContent='',2600);
}
function clearTransient(s) {
  clearFieldSheet(s);
  Object.assign(s,{index:0,fillIndex:null,adding:false,query:'',draft:null,editing:false,pass:'',repeat:'',code:'',pairScan:false,nasStep:0,
    sheet:'',source:'sync',order:'recent',newName:'家庭',identityIcon:2,nasURL:'https://nas.home.arpa:8443'});
}
function go(d,page,message) {
  const s=d.s;
  if(['unlock','welcome','privacy'].includes(page))clearTransient(s);
  if(page==='autofill')s.fillIndex=null;
  if(page==='change-password')s.pass=s.repeat='';
  if(page==='platform')s.index=accountIndex(s,accounts(s)[0]);
  if(page==='generator'&&s.page==='add-item'){s.code=genValue(s)}
  if(page==='sync-nas-setup')s.nasStep=0;
  if(page==='home'&&s.page!=='detail')s.query='';
  if(page==='add-item'&&s.page!=='generator'&&!s.editing&&!s.adding){
    s.draft={...demoDraft(),title:'',user:'',domain:'',pass:''};
  }
  s.sheet='';
  s.page=page;
  paint(d);
  if(message)toast(d,message);
}
function openSheet(d,name) {
  d.s.sheet=name;
  renderSheet(d);
  updateCaption(d);
}
function closeSheet(d) {
  clearFieldSheet(d.s);
  d.s.sheet='';
  d.el.querySelector('.overlay').replaceChildren();
  d.el.querySelector('.view').inert=false;
  const tabs=d.el.querySelector('.tabbar');
  if(tabs)tabs.inert=false;
  updateCaption(d);
}
function renderSheet(d) {
  const {s,el}=d;
  const p=current(s);
  const views={
    profiles:()=>['切换身份',`<p class="description">${s.page==='unlock'?'选择要在本机解锁的身份。':'切换后将立即锁定当前保险库。'}</p>
      ${group(s.profiles.map((_,i)=>profileLine(s,i)).join(''))}
      ${btn('go:welcome',icon('plus',20)+'添加其他身份','secondary')}`],
    'set-default':()=>['选择默认账号',accountList(s,accounts(s),'default')+note('默认账号会排在最前。自动填充前仍需确认。')],
    'switch-account':()=>['切换账号',accountList(s,accounts(s),'switch')+btn('add-account',icon('plus',20)+'添加同平台账号','secondary')],
    'account-choices':()=>['账号选项',group(line('profile','切换账号','','switch-account')+line('checked','更改默认账号','','set-default')+line('plus','添加同平台账号','','add-account'))],
    version:()=>['版本与安全',group(kv('所属身份',esc(p.name))+kv('密钥代次','第 '+p.gen+' 代')+
      kv('版本 ID','rev_8f3a19c2')+kv('本机签名','<span class="ok">双签名已核验</span>'))+
      note('已核对 P-256 与 ML-DSA-65 签名。此结果仅适用于当前版本。')],
    import:()=>['导入已有身份',group(line('scan','面对面配对','使用已解锁的旧设备扫码','pair')+
      line('card','从应急卡恢复','准备加密备份和对应的主密码','go:recovery'))],
    emergency:()=>['本机身份验证',note('查看应急卡前，请先确认当前身份。')+action('使用 Face ID 继续','show-key','face')],
    card:()=>['离线应急卡',keyCard(s,true)+note('仅展示示例密钥。请将应急卡与主密码和完整加密备份分开保存。')+action('完成','dismiss')],
    'peer-options':()=>['设备直连',group(line('warn','模拟并发冲突','两台设备分别修改了同一条记录','peer-conflict','danger'))],
    'nas-options':()=>['管理连接',group(line('cloud','模拟离线','更改保存在本机','nas-offline')+
      line('warn','模拟历史缺口','暂停同步，保留本机副本','nas-gap','danger')+
      line('server','解除绑定','仅断开当前身份的群晖连接','unbind','danger'))],
    unbind:()=>['解除群晖绑定？',note('此操作只会断开当前身份与群晖的连接。不会撤销设备密钥或清除远端副本。')+btn('disconnect','确认解除绑定','secondary destructive')],
    sort:()=>['排列方式',group([['recent','最近使用'],['alpha','按名称排列']].map(([key,label])=>
      btn('order:'+key,label+(s.order===key?icon('check',20):''),'line')).join(''))]
  };
  const custom=s.sheet.startsWith('field-');
  const [title,content]=custom?fieldSheet(s):views[s.sheet]();
  const subpage=['field-choose','field-delete','field-dissolve'].includes(s.sheet);
  const close=round('dismiss',subpage?'back':'x',subpage?'返回':'关闭','plain');
  const dialogLabel=custom?title.replace(/<[^>]*>/g,''):title;
  el.querySelector('.view').inert=true;
  const tabs=el.querySelector('.tabbar');
  if(tabs)tabs.inert=true;
  el.querySelector('.overlay').innerHTML=`<div class="shade" data-act="dismiss"></div>
    <div class="sheet ${custom?'custom-sheet '+s.sheet:''}" role="dialog" aria-label="${dialogLabel}"><div class="grab"></div>
      <div class="sheet-top">${title}${close}</div>${content}</div>`;
}
function populateCode(d) {
  d.s.code=genValue(d.s);
  d.el.querySelector('.pw-value').innerHTML=formattedPass(d.s.code);
}
function refreshResults(d) {
  d.el.querySelector('.results').innerHTML=results(d.s);
}
function handleInput(d,input) {
  const s=d.s;
  const key=input.dataset.field;
  if(!key)return;
  const v=input.value;
  if(key.startsWith('extra'))return fieldInput(s,key,v);
  switch(key){
    case 'query': s.query=v;refreshResults(d);break;
    case 'newName':
      s.newName=v;d.el.querySelector('.profile-preview h3').textContent=v.trim()||'新身份';break;
    case 'pass':
      s.pass=v;d.el.querySelector('.meter-host').innerHTML=passMeter(s.pass);break;
    case 'repeat':s.repeat=v;break;
    case 'length':
      s[s.phrase?'words':'genLen']=Number(v);
      d.el.querySelector('.slider b').textContent=v;
      populateCode(d);break;
    case 'nasURL':
      s.nasURL=v.trim();
      d.el.querySelector('.url-warning').innerHTML=urlWarning(s.nasURL);
      if(s.nasStep){s.nasStep=0;paint(d);field(d,'nasURL').focus()}
      break;
    case 'domain':
      s.draft.domain=v;
      d.el.querySelector('.join-note').innerHTML=joinMessage(s);
      break;
    case 'title':case 'user':case 'loginPass':case 'note':
      s.draft[key==='loginPass'?'pass':key]=v;
  }
}
function saveItem(d) {
  const s=d.s;
  const a=s.draft;
  const p=current(s);
  const domain=a.domain.trim().toLowerCase();
  const site=platformFor(p,domain);
  const first=site[0];
  if(!(first||a.title.trim())||!domain||!a.user.trim()||!a.pass)return toast(d,'请填写平台、域名、用户名和密码');
  if(!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain))return toast(d,'仅填写完整域名，例如 example.com');
  if(site.some(i=>i.user===a.user.trim()&&(!s.editing||i!==selected(s))))return toast(d,'这个用户名已存在，请打开原账号编辑');
  const item={...a,domain,user:a.user.trim(),title:first?.title||a.title.trim(),
    logo:first?.logo||samples.find(i=>i[2]===domain)?.[0]||'globe',fav:first?.fav||false,
    recent:Date.now(),changed:true};
  if(s.editing)p.items[s.index]=item;
  else s.index=p.items.push(item)-1;
  s.draft=null;s.editing=false;s.adding=false;s.code='';s.query='';
  if(p.peer||p.endpoint){
    p.queue++;
    if(!['gap','conflict','offline'].includes(p.mode))p.mode='queued';
  }
  go(d,'detail',site.length>0?'已保存到 '+item.title+' · 共 '+accounts(s).length+' 个账号':'已保存到「'+p.name+'」');
}
function handleAction(d,action,value,button) {
  const {s}=d;
  const p=current(s);
  if(action.startsWith('extra-'))return fieldAction(d,action,value,button);
  switch(action){
    case 'go':go(d,value);break;
    case 'dismiss':cancelFieldSheet(d);break;
    case 'account-choices':case 'switch-account':case 'set-default':
    case 'peer-options':case 'version':case 'profiles':case 'import':case 'nas-options':case 'emergency':case 'sort':case 'unbind':
      openSheet(d,action);break;
    case 'show-key':openSheet(d,'card');break;
    case 'select':
      if(Number(value)===s.active){closeSheet(d);break}
      s.active=Number(value);go(d,'unlock','请解锁「'+current(s).name+'」');break;
    case 'unlock':go(d,'home');break;
    case 'reveal':{
      const f=field(d,value);
      const show=f.type==='password';
      f.type=show?'text':'password';
      button.innerHTML=icon(show?'hide':'eye');
      button.setAttribute('aria-label',show?'隐藏密码':'显示密码');break;
    }
    case 'platform':s.index=Number(value);s.otpStart=Date.now();go(d,'platform');break;
    case 'item':s.index=Number(value);s.otpStart=Date.now();selected(s).recent=Date.now();go(d,'detail');break;
    case 'add-account':
      s.addOrigin=s.page;startAccount(s);go(d,'add-item');break;
    case 'default':{
      const item=p.items[Number(value)];
      if(!accounts(s).includes(item))return;
      p.defaults.set(item.domain,Number(value));
      go(d,'platform','已将 '+item.user+' 设为默认账号');break;
    }
    case 'pick':{
      const item=p.items[Number(value)];
      if(!item||item.domain!=='github.com')return;
      s.fillIndex=Number(value);
      const list=d.el.querySelector('.fill-accounts');
      list.innerHTML=accountList(s,platformFor(p,'github.com'),'pick');break;
    }
    case 'fill':{
      const chosen=p.items[s.fillIndex];
      if(s.page!=='autofill'||chosen?.domain!=='github.com')return;
      chosen.recent=Date.now();go(d,'finished');break;
    }
    case 'favorite':{
      const fav=!selected(s).fav;
      accounts(s).forEach(item=>item.fav=fav);
      paint(d);toast(d,fav?'已收藏整个平台':'已取消收藏');break;
    }
    case 'order':s.order=value;closeSheet(d);refreshResults(d);break;
    case 'clear':field(d,'query').value=s.query='';refreshResults(d);field(d,'query').focus();break;
    case 'copy':toast(d,'模拟复制'+value+' · 30 秒后清除');break;
    case 'identity-icon':s.identityIcon=Number(value);paint(d);break;
    case 'name-next':
      s.newName=s.newName.trim();
      if(!s.newName)return toast(d,'请填写身份名称');
      if(s.profiles.some(p=>p.name===s.newName))return toast(d,'请选择其他名称，以便区分身份');
      go(d,'create-password');break;
    case 'passphrase':
      s.pass=s.repeat=s.pass==='Pearl-Ocean-Fold-34'?'Moon-River-Noon-96':'Pearl-Ocean-Fold-34';
      field(d,'pass').value=field(d,'repeat').value=s.pass;
      d.el.querySelector('.meter-host').innerHTML=passMeter(s.pass);
      if(field(d,'pass').type==='password')d.el.querySelector('[data-act="reveal:pass"]').click();
      break;
    case 'pass-next':case 'change-pass':
      if(action==='change-pass'&&!field(d,'oldPw').value)return toast(d,'请输入当前演示主密码');
      if(!s.pass||s.pass!==s.repeat)return toast(d,'请填写两次相同的示例主密码');
      s.pass=s.repeat='';
      if(action==='change-pass')go(d,'identity-settings','主密码修改完成 · 演示');
      else go(d,'create-emergency');
      break;
    case 'finish-profile':
      if(field(d,'verify').value.trim().toUpperCase()!==keyGroups[2])return toast(d,'请检查第 3 组字符');
      s.profiles.push(newProfile(s.newName,identityIcons[s.identityIcon][0]));s.active=s.profiles.length-1;
      clearTransient(s);go(d,'home','已创建本机身份');break;
    case 'backup':toast(d,'演示仅使用内置备份和应急卡');break;
    case 'recover':
      if(!field(d,'demo').value)return toast(d,'请输入示例主密码');
      s.active=0;go(d,'home','已恢复示例备份');break;
    case 'edit':s.draft=structuredClone(selected(s));s.editing=true;go(d,'add-item');break;
    case 'cancel-edit':{
      const page=s.editing?'detail':s.adding?(s.addOrigin||'platform'):'home';s.draft=null;s.adding=false;s.editing=false;s.code='';go(d,page);break;
    }
    case 'save-item':saveItem(d);break;
    case 'phrase':s.phrase=value==='1';s.code=genValue(s);paint(d);break;
    case 'regenerate':populateCode(d);break;
    case 'accept-code':s.draft.pass=s.code;go(d,'add-item','已填入示例密码');break;
    case 'pair':s.source=s.page;s.pairScan=false;go(d,'sync-pair');break;
    case 'pair-mode':s.pairScan=value==='1';paint(d);break;
    case 'pair-confirm':
      if(s.source==='welcome'||!s.pairScan){if(s.source==='welcome')s.active=0;current(s).peer=true;go(d,'unlock','配对完成，请使用主密码解锁')}
      else {p.peer=true;go(d,'sync','设备已配对')}
      break;
    case 'peer-conflict':p.mode='conflict';go(d,'conflict');break;
    case 'p2p':
      p.mode='verified';p.queue=0;go(d,'sync','直连核验完成');break;
    case 'nas-bind':
      if(!/^https:\/\/[a-z0-9.-]+(:[0-9]{1,5})?$/i.test(s.nasURL))return toast(d,'请使用 HTTPS 示例地址');
      if(!s.nasStep){s.nasStep=1;paint(d);break}
      p.endpoint=s.nasURL;s.nasStep=0;p.mode='queued';p.queue=Math.max(p.queue,1);go(d,'sync-nas','群晖已绑定');break;
    case 'nas-sync':
      if(p.mode==='conflict')return go(d,'conflict');
      if(p.mode==='gap')return go(d,'gap');
      p.mode='pending';p.queue=0;paint(d);toast(d,'群晖已同步，尚未独立核验');break;
    case 'nas-offline':
      if(p.mode!=='gap')p.mode='offline';go(d,'sync-nas');break;
    case 'nas-gap':p.mode='gap';go(d,'gap');break;
    case 'disconnect':
      p.endpoint='';p.mode=p.queue&&p.peer?'queued':'local';go(d,'sync','已断开群晖连接');break;
  }
}
function installControls(d) {
  const el=d.el;
  el.addEventListener('scroll',e=>{
    if(e.target.matches?.('.view'))e.target.classList.toggle('scrolled',e.target.scrollTop>1);
  },true);
  el.addEventListener('toggle',e=>{
    if(e.target.matches?.('details.saved-fields:not([open])')){
      e.target.querySelector('[aria-pressed="true"]')?.click();
    }
  },true);
  el.addEventListener('click',e=>{
    const button=e.target.closest('[data-act]');
    if(!button)return;
    e.preventDefault();
    const [action,value]=button.dataset.act.split(':');
    handleAction(d,action,value,button);
  });
  el.addEventListener('input',e=>handleInput(d,e.target));
  el.addEventListener('keydown',e=>{
    if(e.key==='Enter'&&!e.isComposing && e.target.dataset.field==='verify')el.querySelector('[data-act="finish-profile"]').click();
  });
}
setInterval(()=>{
  for(const {s,el} of devices){
    if(!el.isConnected)continue;
    for(const card of el.querySelectorAll('.otp')){
      const codeLabel=card.querySelector('.otp-code');
      const {seconds,code}=otp(s,Number(codeLabel.dataset.index));
      card.querySelector('.clock').setAttribute('stroke-dasharray',seconds+' 30');
      card.querySelector('.countdown b').textContent=seconds;
      codeLabel.textContent=code;
    }
  }
},1000);
