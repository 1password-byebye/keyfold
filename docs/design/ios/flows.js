// Shared layout pieces for setup, editing and security screens.
const intro = (title,copy)=>`<div class="intro"><h2>${title}</h2><p>${copy}</p></div>`;
const end = content=>`<div class="end">${content}</div>`;
const badge = (sym,tone='')=>`<span class="tile ${tone}">${icon(sym,21)}</span>`;
const line = (sym,title,desc,act,tone='',trail=disclosure)=>btn(act,badge(sym,tone)+
  `<div class="grow"><b>${title}</b>${desc?`<small>${desc}</small>`:''}</div>${trail}`,'line');
const callout = (sym,title,copy,tone='')=>`<div class="callout ${tone}">${icon(sym,22)}<div><b>${title}</b>${copy?`<p>${copy}</p>`:''}</div></div>`;
const kv = (key,value)=>`<div class="kv"><small>${key}</small><span>${value}</span></div>`;
const input = (field,title,value='',hint='',type='text',suffix='')=>`<label class="field">
  <span class="grow"><small>${title}</small><input data-field="${field}" type="${type}" value="${esc(value)}" placeholder="${hint}" autocomplete="off" spellcheck="false"></span>${suffix}</label>`;
const steps = (num,prev)=>nav(`<div class="steps" aria-label="第 ${num} 步，共 3 步">${[1,2,3].map(n=>`<i class="${n<=num?'on':''}"></i>`).join('')}</div>`,back(prev));
function profileLine(s,i) {
  const p=s.profiles[i];
  return btn('select:'+i,avatar(p)+`<div class="grow"><b>${esc(p.name)}</b><small>${i===s.active?'当前身份':'已锁定'}</small></div>`+
    (i===s.active?icon('checked',24):icon('lock',18)),'line profile-row '+(i===s.active?'selected':''));
}
function keyCard(s,existing=false) {
  return `<div class="key-card">${waves('engraving')}<div><i class="brand-mark" aria-hidden="true"></i>Keyfold <small>离线应急卡</small></div>
    <p>${esc(existing?current(s).name:s.newName)}<small>演示密钥</small></p>
    <div class="key-grid">${keyGroups.map((k,i)=>`<span class="${!existing&&i===2?'sample-key':''}">${k}</span>`).join('')}<small>共 13 组 · 52 位</small></div></div>`;
}
screens.welcome = ()=>`<div class="lock-body welcome">${brandArt()}<h1 class="wordmark">Keyfold</h1>
  <p class="tagline">所有钥匙，一处收纳。</p>
  <p class="welcome-copy">无需注册云账号。创建一个本机身份，<br>离线也能管理和使用密码。</p>
  ${end(action('创建新身份','go:create-identity')+btn('import','导入已有身份','secondary')+btn('go:unlock','解锁本机保险库'+icon('next',14),'text-button'))}</div>`;
screens['create-identity'] = s=>pad(`${steps(1,'welcome')}${intro('创建本机身份','为身份取个名字，方便区分生活和工作。')}
  <div class="profile-preview">${avatar({glyph:identityIcons[s.identityIcon][0]},'large')}<h3>${esc(s.newName||'新身份')}</h3></div>
  ${group(input('newName','身份名称',s.newName,'例如，个人或工作'))}
  ${heading('身份图标')}<div class="identity-icons">${identityIcons.map(([glyph,label],i)=>
    `<button type="button" data-act="identity-icon:${i}" aria-label="${label}" aria-pressed="${s.identityIcon===i}">${icon(glyph,22,1.8)}</button>`).join('')}</div>
  ${note('身份名称仅显示在本机。每个身份都有独立的主密码和同步设置。')}
  ${end(action('继续','name-next'))}`);
function passMeter(value) {
  const level=Math.min(4,Math.floor(value.length/4));
  return `<div class="meter">${[1,2,3,4].map(n=>`<i class="${n<=level?'on':''}"></i>`).join('')}<span>${value.length} 位</span></div>`;
}
function passwords(s,changing=false) {
  return `${changing?nav('修改主密码',back('identity-settings')):steps(2,'create-identity')}
    ${intro(changing?'设置新主密码':'设置主密码','在新设备上恢复保险库时，需要主密码和应急卡中的密钥。')}
    ${group((changing?input('oldPw','当前主密码','','输入演示主密码','password'):'')+
      input('pass',changing?'新主密码':'主密码',s.pass,'仅输入示例内容','password',reveal('pass'))+
      input('repeat','确认主密码',s.repeat,'再输入一次','password',reveal('repeat')))}
    <div class="meter-host">${passMeter(s.pass)}</div>
    ${btn('passphrase',icon('spark',20)+'使用建议词组','text-button suggest')}
    ${callout('warn','请牢记主密码','Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。','pending')}
    ${end(action(changing?'确认修改':'继续',changing?'change-pass':'pass-next'))}`;
}
screens['create-password']=s=>pad(passwords(s));
screens['change-password']=s=>pad(passwords(s,true));
screens['create-emergency'] = s=>pad(`${steps(3,'create-password')}${intro('保存离线应急卡','抄下全部 13 组字符，放在安全的地方。')}
  ${keyCard(s)}
  ${heading('确认抄录无误')}${group(input('verify','输入高亮的第 3 组字符','','4 位字符'))}
  ${note('应急卡、主密码和完整加密备份需要分开保管。')}
  ${end(action('完成创建','finish-profile'))}`);
screens.recovery=()=>pad(`${nav('从备份恢复',back('welcome'))}
  ${intro('找回应急材料','使用对应身份的加密备份、离线应急卡和主密码，在这台 iPhone 上恢复。')}
  ${group(line('note','加密备份','Keyfold.demo · 示例备份','backup')+line('card','应急卡','示例密钥 · 13 组','backup'))}
  ${heading('确认身份')}${group(input('demo','主密码','Keyfold-demo','仅输入示例密码','password',reveal('demo')))}
  ${callout('warn','请核对备份时间','备份可能缺少后续更改。恢复后，请与可信设备直连核验。','pending')}
  ${end(action('预览恢复结果','recover','face'))}`);

function demoDraft() {
  return {title:'Linear',domain:'linear.app',user:'jianbo@example.com',pass:'r4V!q8K#w92Hk@bM5aJx',note:'',sections:emptySections()};
}
function startAccount(s,example=false) {
  const platform=selected(s);
  s.adding=true;
  s.editing=false;
  s.draft={...demoDraft(),title:platform.title,domain:platform.domain,
    user:example?'release@example.com':'',pass:example?demoDraft().pass:''};
}
function joinMessage(s) {
  const host=s.draft.domain.trim().toLowerCase();
  const site=platformFor(current(s),host);
  if(!site.length||s.editing)return note('只在域名完全匹配时提供自动填充。');
  return note(`将添加到 ${esc(site[0].title)}，保留已有的 ${site.length} 个账号。`,'join-copy');
}
screens['add-item'] = s=>{
  const d=s.draft??=demoDraft();
  const bound=s.adding||s.editing;
  const platform=bound?`<div class="bound">${logo(selected(s))}<div class="grow"><b>${esc(d.title)}</b><small>${esc(d.domain)}</small></div>${icon('lock',18)}</div>`:
    input('title','平台名称',d.title,'网站或应用名称')+input('domain','精确域名',d.domain,'example.com','text',icon('globe',21));
  return pad(`${nav(s.editing?'编辑账号':s.adding?'添加同平台账号':'添加登录信息',round('cancel-edit','x','取消'),btn('save-item','保存','text-button'))}
    <div class="target${bound?'':' general'}">${avatar(current(s))}${esc(current(s).name)}</div>
    ${group(platform)}
    <div class="join-note">${joinMessage(s)}</div>
    ${heading('登录凭据')}${group(input('user','用户名',d.user,'邮箱或用户名')+
      input('loginPass','密码',d.pass,'输入演示密码','password',reveal('loginPass'))+
      btn('go:generator',icon('spark',20)+'生成新密码'+disclosure,'generate'))}
    ${editSections(d)}
    ${group(`<label class="field"><span class="grow"><small>备注</small><textarea rows="2" data-field="note" placeholder="可选" spellcheck="false">${esc(d.note)}</textarea></span></label>`)}
    ${note('设计预览仅使用示例数据，请勿输入真实密码。')}`);
};
function genValue(s) {
  if(s.phrase)return ['Cloud','Fern','Sky','Wave','Blue','Kite','Snow','Bloom','Iris','Pine','Spring','Leaf']
    .sort(()=>Math.random()-.5).slice(0,s.words||5).join('-');
  const sample='abcdefghijkmnopqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ346789#!@&*';
  return Array.from({length:s.genLen},()=>sample[Math.floor(Math.random()*sample.length)]).join('');
}
function formattedPass(value) {
  return Array.from(value,v=>/[0-9]/.test(v)?`<em>${v}</em>`:/[^a-zA-Z]/.test(v)?`<i>${esc(v)}</i>`:v).join('');
}
function segment(labels,index,act) {
  return `<div class="segment">${labels.map((title,i)=>btn(act+':'+i,title,index===i?'picked':'')).join('')}</div>`;
}
screens.generator=s=>{
  const d=s.draft??=demoDraft();
  s.code||=d.pass;
  const len=s.phrase?(s.words||5):s.genLen;
  return pad(`${nav('密码生成器',back('add-item'))}
    ${segment(['随机字符','易记词组'],Number(s.phrase),'phrase')}
    <div class="generated">${waves('etch')}<div class="pw-value">${formattedPass(s.code)}</div>
      ${btn('regenerate',icon('sync',18)+'重新生成','text-button')}</div>
    ${group(`<div class="slider"><div>${s.phrase?'词组数量':'密码长度'}<b>${len}</b></div><input type="range" aria-label="长度" min="${s.phrase?3:14}" max="${s.phrase?7:32}" value="${len}" data-field="length"></div>`+
      (s.phrase?kv('分隔符','连字符  -'):kv('字符集','大小写字母、数字、符号')))}
    ${note('此处生成的示例密码仅供设计预览使用。')}
    ${end(action('使用此密码','accept-code'))}`);
};

function webPreview(s,blocked=false) {
  const site=platformFor(current(s),'github.com');
  if(site.length&&!site.includes(current(s).items[s.fillIndex]))s.fillIndex=accountIndex(s,site[0]);
  const domain=blocked?'github.example':'github.com';
  return `<div class="web">
    <div class="address">${icon('lock',15)}${domain}</div>
    <div class="web-form" aria-hidden="true">${logo({logo:'github'},'big')}<h2>Sign in to GitHub</h2>
      <p>Username or email address</p><div></div><p>Password</p><div></div><b>Sign in</b></div></div>
    <div class="shade static"></div><div class="sheet docked">
      <div class="grab"></div><div class="sheet-top"><i class="brand-mark" aria-hidden="true"></i>Keyfold ${round('go:home','x','关闭','plain')}</div>
      ${blocked?`<div class="warn-icon">${icon('stop',38)}</div><h2>已阻止自动填充</h2>
        <p class="description">当前网站与保存的域名不一致，请核对网址。</p>
        ${group(kv('当前网站','<b class="danger">github.example</b>')+kv('保存的域名','github.com'))}
        ${btn('go:home','关闭','secondary')}`:
      site.length?`<h2>选择 GitHub 账号</h2>
        <p class="match ok">${icon('shield',19)}域名完全匹配 · github.com</p>
        <div class="fill-accounts">${accountList(s,site,'pick')}</div>
        <p class="target">${avatar(current(s))}${esc(current(s).name)}</p>
        ${action('使用 Face ID 填充','fill','face')}`:
      `<h2>没有匹配的登录信息</h2>${note('当前身份没有保存 github.com 的密码。')}${btn('profiles','切换身份','secondary')}`}
    </div>`;
}
screens.autofill=s=>webPreview(s);
screens.blocked=s=>webPreview(s,true);
screens.finished=s=>pad(`<div class="center-state"><div class="success-icon">${icon('checked',54)}</div><h2>已填充至 github.com</h2>
    ${note(esc(current(s).items[s.fillIndex??0].user))}${note('Face ID 确认与填充效果预览')}</div>${end(action('返回保险库','go:home'))}`);
function syncArt(host='laptop') {
  return `<div class="sync-art">${waves('sky')}<div class="mini-phone"><i class="brand-mark" aria-hidden="true"></i></div>
    <div class="joiner"><i></i><span>${icon('sync',22,2.2)}</span><i></i></div>
    ${host==='laptop'?'<div class="mini-mac"><i class="brand-mark" aria-hidden="true"></i></div>':'<div class="mini-nas"><i></i><i></i><i></i><i></i></div>'}</div>`;
}
function statusCard(s) {
  const p=current(s);
  const [tone,sym,title]=syncInfo[p.mode];
  const desc={
    pending:'与另一台可信设备直连，核对是否缺少更改。',
    local:'可随时配对附近的设备，或绑定自建中心。',
    gap:'保留本机副本。请先与可信设备核对缺失的版本。',
    conflict:'两台设备都修改了同一条记录，需手动合并。',
    offline:'待网络恢复后，可再次发起群晖同步。',
    verified:'刚刚已与 MacBook Pro 核对双方的版本记录。',
    queued:'请连接可信设备，或将更改上传到群晖。'
  };
  return callout(sym,title,desc[p.mode],tone);
}
screens.sync = s=>{
  const p=current(s);
  const failed=p.mode==='gap'||p.mode==='conflict';
  return rootPage(s,'同步',`${syncArt(p.peer?'laptop':'server')}${statusCard(s)}
    ${heading('同步方式')}
    ${group(line('laptop','设备直连',p.peer?'MacBook Pro · 同一局域网':'暂无已配对设备','go:sync-p2p')+
      line('server','群晖自建中心',p.endpoint?p.endpoint.replace('https://',''):'未绑定',p.endpoint?'go:sync-nas':'go:sync-nas-setup'))}
    ${note('两种方式可交替使用，仅同步当前身份的加密数据。')}
    ${failed?btn('go:'+(p.mode==='gap'?'gap':'conflict'),'查看详情','secondary'):btn('pair',icon('plus',20)+'配对新设备','secondary')}`);
};
screens['sync-p2p']=s=>{
  const p=current(s);
  return pad(`${nav('设备直连',back('sync'),p.peer?round('peer-options','more','同步情景'):'')}${syncArt()}
    ${intro('附近的设备','请在两台设备上打开 Keyfold，并连接同一局域网。')}
    ${p.peer?`${group(line('laptop','MacBook Pro','已配对 · 在线','go:devices'))}
      ${heading('本次同步')}${group(kv('本机待发送',p.queue+' 个版本')+kv('上次直连',p.mode==='verified'?'刚刚':'昨天 18:32'))}
      ${p.mode==='verified'||p.mode==='gap'||p.mode==='conflict'?statusCard(s):note('直连时，双方交换更改并核对版本记录。')}`:note('暂未发现已配对的设备。')}
    ${end((p.peer?action(p.mode==='conflict'?'查看冲突':'开始直连同步',p.mode==='conflict'?'go:conflict':'p2p','sync'):'')+
      btn('pair','配对新设备','text-button'))}`);
};
// Non-scannable demonstration pattern.
function pairPattern() {
  let path='';
  for(let x=0;x<29;x++)for(let y=0;y<29;y++){
    if((x<8&&y<8)||(x>20&&y<8)||(x<8&&y>20))continue;
    if((x*73+y*29+x*y*13+x*x+3*y*y)%23<12)path+=`M${x} ${y}h1v1h-1z`;
  }
  return `<svg class="qr" viewBox="-2 -2 33 33" shape-rendering="crispEdges" aria-label="演示配对图样"><path d="${path}"/>
    ${[[0,0],[22,0],[0,22]].map(([x,y])=>`<path fill-rule="evenodd" transform="translate(${x} ${y})" d="M0 0h7v7H0zM1 1h5v5H1zM2 2h3v3H2z"/>`).join('')}</svg>`;
}
screens['sync-pair'] = s=>pad(`${nav('面对面配对',back(s.source))}
  ${segment(['显示配对码','扫描新设备'],Number(s.pairScan),'pair-mode')}
  <div class="pairing">${s.pairScan?`<div class="scan-standin">${icon('scan',118,1)}</div><h3>对准新设备的配对码</h3>`:
    `${pairPattern()}<h3>用已解锁的旧设备扫码</h3>`}
    ${note('配对码仅用于本次会话，不含主密码或保险库密钥。')}</div>
  ${callout('shield','扫码后请核对指纹','确保两台设备上显示的每一组字符都相同。')}
  ${end(action('核对会话指纹','go:fingerprint')+btn('go:recovery','改用应急卡恢复','text-button'))}`);
screens.fingerprint=s=>pad(`${nav('确认配对',back('sync-pair'))}${syncArt()}
  ${intro('核对会话指纹','请对照另一台设备，逐组核对全部字符。')}
  <div class="fingerprint">7A3F &nbsp;92C1 &nbsp;E40B<br>51D8 &nbsp;39A6 &nbsp;B47D</div>
  ${note('配对成功后，新设备仍需输入主密码才能解锁。')}
  ${end(action('全部一致，确认配对','pair-confirm')+btn('go:mismatch','不一致，停止配对','text-button danger'))}`);
screens.mismatch=()=>pad(`<div class="center-state"><div class="warn-icon">${icon('stop',43)}</div>
  <h2>配对已暂停</h2>${note('会话指纹不一致，未向新设备发送密钥。请检查设备并重新扫码。')}</div>
  ${end(action('重新配对','go:sync-pair'))}`);
screens['sync-nas-setup'] = s=>pad(`${nav('绑定群晖',back('sync'))}
  ${intro('连接自建中心','为「'+esc(current(s).name)+'」添加一个同步地址。建议通过局域网或 VPN 访问。')}
  ${group(input('nasURL','群晖地址',s.nasURL,'https://nas.home.arpa:8443','url'))}
  <div class="url-warning">${urlWarning(s.nasURL)}</div>
  ${heading('核对证书指纹')}
  ${group('<div class="cert">3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC<br>68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1</div>')}
  ${note('请与 DSM 中的完整指纹比对，若不一致请停止。')}
  ${s.nasStep?callout('server','等待群晖审批','在 DSM 的 Keyfold 套件中批准这台 iPhone 接入。','pending'):
    callout('key','独立设备授权','接入中心不需要保险库主密码。')}
  ${end(action(s.nasStep?'模拟审批通过':'指纹一致，申请接入','nas-bind'))}`);
function urlWarning(value) {
  return value==='https://nas.home.arpa:8443'?'':callout('warn','请核对访问地址','示例以外的地址不会连接。请勿直接暴露群晖管理端口。','pending');
}
screens['sync-nas']=s=>{
  const p=current(s);
  return pad(`${nav('群晖同步',back('sync'))}${syncArt('server')}
    ${p.mode==='verified'?callout('cloud','群晖已绑定','自建中心无法独立核验历史，请以直连结果为准。'):statusCard(s)}
    ${heading('连接信息')}${group(kv('地址',esc(p.endpoint))+kv('空间',p.space)+kv('待上传',p.queue+' 个版本'))}
    ${btn('nas-options',icon('more')+'管理连接','text-button manage')}
    ${end(action(p.mode==='gap'?'查看缺失版本':p.mode==='offline'?'重新连接':'立即同步',p.mode==='gap'?'go:gap':'nas-sync','sync')+btn('go:sync-p2p','与可信设备直连核验','text-button'))}`);
};
screens.gap=s=>pad(`${nav('同步详情',back('sync-nas'))}
  <div class="center-state risk"><div class="warn-icon">${icon('warn',40)}</div><h2>同步已暂停</h2>
    ${note('群晖返回的历史缺少一个前序版本。已保留本机记录，不会覆盖你的更改。')}</div>
  ${group(kv('来源','群晖自建中心')+kv('缺少的版本','rev_84c1e20d')+kv('本机副本','已保留'))}
  ${note('请与另一台可信设备直连，核对并补齐缺少的记录后再继续同步。')}
  ${end(action('前往设备直连','go:sync-p2p','laptop')+btn('go:home','返回本机保险库','text-button'))}`);
screens.conflict=s=>pad(`${nav('版本冲突',back('sync'))}${intro('两台设备都做了更改','两个版本均已保留。在 Mac 上逐项核对并合并后，再次发起直连。')}
  ${group(kv('本机','rev_2b8c52f3')+kv('MacBook Pro','rev_84c1e20d'))}${end(action('返回同步','go:sync'))}`);
screens['identity-settings']=s=>{
  const p=current(s);
  return rootPage(s,'身份与安全',`<div class="profile-panel">${avatar(p,'large')}<h3>${esc(p.name)}</h3><small>第 ${p.gen} 代密钥 · ${p.space}</small></div>
    ${group(line('profile','管理本机身份',s.profiles.length+' 个独立身份','profiles')+line('laptop','已授权设备',p.peer?'iPhone、MacBook Pro':'此 iPhone','go:devices'))}
    ${heading('保护与恢复')}
    ${group(line('key','修改主密码','','go:change-password')+line('card','查看离线应急卡','','emergency')+
      line('hide','预览后台遮挡','','go:privacy'))}
    ${btn('go:unlock',icon('lock',19)+'立即锁定','secondary')}`);
};
screens.devices=s=>pad(`${nav('已授权设备',back('identity-settings'))}
  ${intro('受信任的设备','仅显示「'+esc(current(s).name)+'」已授权的设备。')}
  ${group(kv('此 iPhone','本机')+(current(s).peer?kv('MacBook Pro','已配对'):''))}
  ${note('设备遗失后，请在 Mac 上撤销设备授权并轮换密钥。仅断开群晖连接不会撤销旧密钥。')}
  ${end(action('配对新设备','pair','plus'))}`);
screens.privacy=()=>`<div class="privacy">${brandArt()}<h2>Keyfold</h2><p>${icon('lock',15)}保险库已锁定</p>
  ${btn('go:unlock','返回解锁','text-button')}</div>`;
