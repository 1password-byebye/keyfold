// Each preview has its own ephemeral sample data. Nothing is sent or stored.
const samples = [
  ['github','GitHub','github.com','jianbo@example.com',true,'用于个人项目开发和私有仓库。'],
  ['notion','Notion','notion.so','jianbo@example.com'],
  ['cloudflare','Cloudflare','dash.cloudflare.com','ops@example.com'],
  ['dropbox','Dropbox','dropbox.com','me@example.com'],
  ['google','Google','accounts.google.com','jianbo@example.com',true,'用于个人邮件和日历。'],
  ['apple','Apple 账户','account.apple.com','me@example.com',true],
  ['figma','Figma','figma.com','design@example.com',true],
  ['server','群晖 DSM','nas.home.arpa','nas-admin'],
  ['microsoft','Microsoft','login.live.com','me@example.com'],
  ['github','GitHub','github.com','open-source@example.com',true,'用于维护开源组织和发布新版本。'],
  ['github','GitHub','github.com','qa-lab@example.com',true,'用于验证新版本的登录流程。'],
  ['google','Google','accounts.google.com','studio@example.com',true,'用于设计资料。']
];
const identityIcons=[['user','个人'],['work','工作'],['house','家庭'],['shield','盾牌'],['star','星标']];
const keyGroups='7X9M Q4VP M8KQ 3NWF 9C2H B6JX R4TY 5D8E CL36 9PGH W2QF A73B D5NC'.split(' ');
function sampleItem([logo,title,domain,user,fav=false,note=''],i) {
  return {logo,title,domain,user,fav,note,recent:-i,pass:'Kf-demo!34Ax#'+(82-i),sections:sampleSections(logo,user)};
}
function newProfile(name, glyph, items=[]) {
  return {name,glyph,items,defaults:new Map(),mode:'local',peer:false,endpoint:'',queue:0,gen:1,space:'sp_4d18…c902'};
}
function deviceState() {
  const personal = newProfile('Jianbo · 个人','user',samples.map(sampleItem));
  Object.assign(personal,{mode:'pending',peer:true,endpoint:'https://nas.home.arpa:8443',gen:2,space:'sp_9a7c…b61d'});
  const work = newProfile('Jianbo · 工作','work',[
    ['microsoft','Microsoft 365','login.microsoftonline.com','jianbo@work.example',true],
    ['work','公司内网','sso.corp.example','jianbo'],
  ].map(sampleItem));
  return {profiles:[personal,work],active:0,index:0,query:'',order:'recent',sheet:'',draft:null,
    newName:'家庭',identityIcon:2,pass:'',repeat:'',genLen:20,phrase:false,code:'',otpStart:Date.now(),
    pairScan:false,source:'sync',nasStep:0,nasURL:'https://nas.home.arpa:8443'};
}
const current = s=>s.profiles[s.active];
const selected = s=>current(s).items[s.index];
const esc = value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const screens = {};
const disclosure = `<span class="chev">${icon('next',15,2.4)}</span>`;
const btn = (act, content, cls='', label='')=>`<button type="button" class="${cls}" data-act="${act}" ${label?`aria-label="${label}"`:''}>${content}</button>`;
const round = (act, sym, label, cls='', size=22)=>btn(act,icon(sym,size), 'round '+cls,label);
const back = page=>round('go:'+page,'back','返回','',22);
const nav = (title,left='',right='')=>`<div class="nav"><div>${left}</div><strong>${title}</strong><div>${right}</div></div>`;
const avatar = (p,cls='')=>`<span class="avatar ${cls}">${icon(p.glyph,19,1.7,p.glyph==='user')}</span>`;
const identity = s=>btn('profiles',avatar(current(s))+`<b>${esc(current(s).name)}</b>`+icon('down',14,2.5),'identity');
const pad = content=>`<div class="pad">${content}</div>`;
const heading = (title,right='')=>`<div class="section-h"><h3>${title}</h3>${right}</div>`;
const group = content=>`<div class="group">${content}</div>`;
const action = (text,name,sym='')=>btn(name,(sym?icon(sym,22):'')+text,'primary');
const note = (text,cls='')=>`<p class="hint ${cls}">${text}</p>`;
const tabs = [
  ['home','vault','保险库'],['sync','sync','同步'],['autofill','autofill','自动填充'],['identity-settings','profile','身份安全']
];
function tabbar(s) {
  return `<nav class="tabbar" aria-label="主导航">${tabs.map(([page,sym,title])=>
    btn('go:'+page,`${icon(sym,25,page===s.page?2.1:1.8)}${title}`,page===s.page?'active':'')).join('')}</nav>`;
}
function rootPage(s,title,content,actions=round('go:unlock','lock','锁定')) {
  return `<div class="main-pad"><div class="topline">${identity(s)}<div class="cluster">${actions}</div></div>
    <h1>${title}</h1>${content}</div>`;
}
const syncInfo = {
  pending:['pending','cloud','群晖已同步 · 未独立核验'],
  verified:['ok','shield','已与 Mac 直连核验'],
  local:['neutral','phone','仅保存在本机'],
  queued:['pending','sync','本机有更改待同步'],
  offline:['pending','cloud','群晖离线 · 已保存到本机'],
  gap:['danger','warn','历史记录不完整 · 同步已暂停'],
  conflict:['danger','warn','存在冲突 · 两个版本均已保留']
};
function syncLabel(s) {
  const [tone,sym,copy] = syncInfo[current(s).mode];
  return btn('go:sync',icon(sym,17,2)+copy+icon('next',12,2.2),'sync-label '+tone);
}
function reveal(target) {
  return round('reveal:'+target,'eye','显示密码','plain reveal',22);
}
const lockFoot = `<div class="lock-foot">${icon('lock',14,2.1)}仅在本机解锁，主密码不会上传</div>`;
screens.unlock = s=>`<div class="lock-body">
  ${brandArt()}
  <h1 class="wordmark">Keyfold</h1>
  <p class="tagline">所有钥匙，一处收纳。</p>
  ${identity(s)}
  <div class="unlock-input">${icon('key',22)}<input aria-label="演示主密码" data-field="demo" type="password" value="Keyfold-demo" autocomplete="off" readonly>${reveal('demo')}</div>
  ${action('解锁保险库','unlock','face')}
  ${btn('go:welcome','添加其他身份','text-button')}
  ${lockFoot}</div>`;

// Only group credentials inside the current local profile. The domain key is
// exact, never a display name or a suffix. Account array positions are stable.
function platformFor(profile,domain) {
  const items=profile.items.filter(item=>item.domain===domain);
  const primary=profile.items[profile.defaults.get(domain)];
  if(primary&&primary.domain===domain)items.unshift(...items.splice(items.indexOf(primary),1));
  return items;
}
const accounts = s=>platformFor(current(s),selected(s)?.domain);
const accountIndex = (s,item)=>current(s).items.indexOf(item);
const platformStar = item=>btn('favorite',icon('star',22,1.8,item.fav),'round '+(item.fav?'gold':''),item.fav?'取消收藏平台':'收藏平台');
function results(s) {
  const p=current(s);
  const q=s.query.trim().toLowerCase();
  const sites=Array.from(new Set(p.items.map(i=>i.domain)),domain=>platformFor(p,domain));
  const hits=site=>site.filter(i=>[i.title,i.domain,i.user].some(v=>v.toLowerCase().includes(q)));
  const found=sites.filter(site=>hits(site).length);
  const last=site=>Math.max(...site.map(i=>i.recent));
  found.sort((a,b)=>s.order==='alpha'?a[0].title.localeCompare(b[0].title,'zh'):last(b)-last(a));
  const favorites=sites.filter(([i])=>i.fav);
  const open=site=>(site.length>1?'platform:':'item:')+accountIndex(s,site[0]);
  const top=!q&&favorites.length?`<section class="faves">${heading('个人收藏')}
    <div class="fav-track">${favorites.map(site=>btn(open(site),logo(site[0])+`
      ${site.length>1?`<b class="fav-count">${site.length}</b>`:''}<span>${esc(site[0].title)}</span>`,'fav')).join('')}</div></section>`:'';
  const rows=found.map(site=>{
    const matches=hits(site);
    const item=matches[0];
    const multi=site.length>1;
    const subtitle=q&&matches.length===1?item.user:multi?item.domain:item.user;
    return btn(open(matches),logo(item)+`<span class="grow"><b>${esc(item.title)}</b><small>${esc(subtitle)}</small></span>
      ${multi?`<span class="many">${site.length} 个账号</span>`:''}`+disclosure,'item');
  }).join('');
  const empty=`<div class="empty">${icon(q?'search':'vault',41,1.5)}<h3>${q?'没有找到匹配的账号':'还没有登录信息'}</h3>
    ${q?note('试试搜索平台、域名、用户名或邮箱。'):btn('go:add-item',icon('plus',18)+'添加第一条登录信息','text-button')}</div>`;
  return top+heading(`${q?'搜索结果':'全部平台'}<span class="count">${found.length}</span>`,
    btn('sort',icon('sort',17,2)+(s.order==='alpha'?'名称':'最近使用'),'sort'))+(rows?group(rows):empty);
}
screens.home = s=>rootPage(s,`保险库${syncLabel(s)}`,
  `<label class="search">${icon('search',21,2.2)}
    <input data-field="query" aria-label="搜索保险库" placeholder="搜索平台、用户名或邮箱" value="${esc(s.query)}" autocomplete="off" spellcheck="false">
    ${round('clear','x','清除搜索','plain clear',16)}</label><div class="results">${results(s)}</div>`,
  round('go:unlock','lock','锁定')+round('go:add-item','plus','添加登录信息','blue',26));

function otp(s,index=s.index) {
  const time=Math.floor((Date.now()-s.otpStart)/1000)+6;
  const code=(482917+Math.floor(time/30)*81533+index*15642)%1000000;
  return {seconds:30-time%30,code:String(code).padStart(6,'0').replace(/(.{3})(.{3})/,'$1 $2')};
}
function otpCard(s,index=s.index,caption='动态验证码') {
  const {seconds,code}=otp(s,index);
  return btn('copy:验证码',`${waves('etch')}
    <span class="grow"><small>${esc(caption)}</small><strong class="otp-code" data-index="${index}">${code}</strong></span>
    <span class="countdown"><svg viewBox="0 0 44 44"><circle cx="22" cy="22" r="19"/><circle class="clock" cx="22" cy="22" r="19" pathLength="30" stroke-dasharray="${seconds} 30"/></svg><b>${seconds}</b></span>
    ${icon('copy')}`,'otp','复制动态验证码');
}
const copyBtn = label=>round('copy:'+label,'copy','复制'+label,'plain ink-brand');
screens.detail = s=>{
  const item=selected(s);
  if(!item)return screens.home(s);
  const {title,user,domain,pass,note:comment}=item;
  const multi=accounts(s).length>1;
  const left=back(multi?'platform':'home');
  const menu=multi?round('account-choices','more','账号选项'):platformStar(item);
  const extended=item.sections.some(part=>part.name||part.fields.some(f=>f.type!=='otp'));
  return pad(`${nav(extended?'账号详情':'',left,menu+btn('edit','编辑','round edit'))}
    <div class="detail-title${extended?' compact-title':''}">${logo(item,'big')}<div><h2>${esc(title)}</h2>
      ${btn('copy:域名',icon('globe',15)+esc(domain),'domain')}</div>
      ${multi?btn('switch-account','切换账号'+icon('down',14,2.5),'account-switch'):''}</div>
    ${group(`<div class="info-row"><div class="grow"><small>用户名</small><b class="login-name" dir="auto">${esc(user)}</b></div>${copyBtn('用户名')}</div>
      <div class="info-row"><div class="grow"><small>密码</small>
      <input type="password" aria-label="登录密码" data-field="loginPass" readonly value="${esc(pass)}"></div>
      ${reveal('loginPass')}${copyBtn('密码')}</div>`)}
    ${readSections(s,item)}
    ${comment?`<div class="memo"><small>备注</small><p>${esc(comment)}</p></div>`:''}
    ${!multi?btn('add-account',icon('plus',18)+'添加同平台账号','text-button add-another'):''}
    ${btn('version',icon('shield',21)+'<span>版本与安全</span><small class="ok">签名已核验</small>'+disclosure,'version')}
    <p class="stamp">${item.changed?'刚刚修改':'上次修改于昨天 18:32'}</p>`);
};

// Each screen identifies a credential by the exact username or email used to sign in.
function accountRow(s,item,mode='open',primary=false) {
  const i=accountIndex(s,item);
  const active=(mode==='pick'&&s.fillIndex===i)||(mode==='default'&&primary)||(mode==='switch'&&s.index===i);
  const act={open:'item:',pick:'pick:',switch:'item:',default:'default:'}[mode];
  const trailing=mode==='open'?disclosure:active?icon('checked',24):'<span class="radio"></span>';
  const status=primary&&mode!=='default'?'<small>默认账号</small>':'';
  return btn(act+i,`<span class="account-icon">${icon('user',21,1.8)}</span>
    <span class="grow">${status}<b dir="auto" class="login-name">${esc(item.user)}</b></span>${trailing}`,
    'account'+(active?' picked':''));
}
function accountList(s,site,mode) {
  return group(site.map((item,i)=>accountRow(s,item,mode,i===0)).join(''));
}
screens.platform=s=>{
  const site=accounts(s);
  if(!site.length)return screens.home(s);
  const main=site[0];
  return pad(`${nav('',back('home'),platformStar(main)+(site.length>3?round('add-account','plus','添加同平台账号','blue',25):''))}
    <div class="detail-title">${logo(main,'big')}<h2>${esc(main.title)}</h2>
      ${btn('copy:域名',icon('globe',15)+esc(main.domain),'domain')}</div>
    ${heading('我的账号<span class="count">'+site.length+'</span>',btn('set-default','更改默认','sort'))}
    <div class="primary-account">${accountRow(s,main,'open',true)}
      ${platformOTP(s,main)}</div>
    ${site.length>1?group(site.slice(1).map(item=>accountRow(s,item)).join('')):''}
    ${btn('add-account',icon('plus',21,2.1)+'添加 '+esc(main.title)+' 账号','secondary add-account')}
    ${note('自动填充时默认账号排在首位，也可以改选。','account-tip')}`);
};
