// Fields are scoped to one credential. The first section holds ungrouped fields.
// Only the mock OTP's display index is kept, never its setup value.
const fieldTypes = {
  question: {name:'安全问题', icon:'question', secret:true},
  password: {name:'密码', icon:'key', secret:true},
  otp:      {name:'一次性密码', icon:'timer'},
  text:     {name:'文本', icon:'text'},
  url:      {name:'网址 (URL)', icon:'link', placeholder:'https://example.com'},
  email:    {name:'电子邮件', icon:'mail', placeholder:'name@example.com'},
  tel:      {name:'电话', icon:'handset', placeholder:'输入电话号码'},
  address:  {name:'地址', icon:'location'}
};
const emptySections=()=>[{name:'',fields:[]}];
const fieldTypeIcon=type=>`<span class="kind kind-${type}">${icon(fieldTypes[type]?.icon||'folder',21,1.85)}</span>`;
const hiddenValue='••••••••••';
const defaultQuestion='你小时候最喜欢哪本书？';

const sampleFieldUser='open-source@example.com';
function sampleSections(logo,user) {
  const sections=emptySections();
  if (!['apple','dropbox'].includes(logo)) {
    sections[0].fields.push({type:'otp',label:'动态验证码',slot:0});
  }
  if (logo==='github'&&user===sampleFieldUser) {
    sections.push(
      {name:'账号恢复',fields:[
        {type:'question',label:defaultQuestion,value:'Demo-Book-07'},
        {type:'email',label:'备用邮箱',value:'backup@example.com'}
      ]},
      {name:'项目资料',fields:[
        {type:'url',label:'项目主页',value:'https://example.com/keyfold'},
        {type:'text',label:'组织名称',value:'Keyfold Studio'}
      ]}
    );
  }
  return sections;
}

function startFieldScene(s,page) {
  s.index=current(s).items.findIndex(i=>i.domain==='github.com'&&i.user===sampleFieldUser);
  if (page==='field-groups') {s.page='detail';return}
  s.page='add-item';
  s.editing=true;
  const [question]=selected(s).sections[1].fields.splice(0,1);
  s.draft=structuredClone(selected(s));
  s.targetSection=1;
  if(page==='field-menu')s.sheet='field-menu';
  else {
    s.sheet='field-edit';
    s.fieldDraft={...question,section:1};
  }
}

function platformOTP(s,item) {
  const first=item.sections.flatMap(part=>part.fields).find(f=>f.type==='otp');
  return first?otpCard(s,accountIndex(s,item)+100*first.slot,first.label):'';
}
function fieldPreview(f) {
  if (fieldTypes[f.type].secret)return hiddenValue;
  if (f.type==='otp')return '已设置';
  if (f.type==='address')return [f.region,f.value,f.postal].filter(Boolean).join(' ');
  return f.value;
}
function fieldLine(f,path) {
  return btn('extra-edit:'+path,fieldTypeIcon(f.type)+
    `<span class="grow"><b>${esc(f.label)}</b><small>${esc(fieldPreview(f))}</small></span>`+disclosure,'extra-line');
}
function editSections(draft) {
  return `<div class="edit-sections">${draft.sections.map(({name,fields},i)=>{
    const title=i?`<div class="section-h"><h3>${esc(name)}</h3>${round('extra-group:'+i,'more','编辑组','plain')}</div>`:'';
    const add=btn('extra-add:'+i,icon('addCircle',21)+(i?'添加到此组':'添加更多'),'add-more');
    return `<section data-section="${i}">${title}
      ${group(fields.map((f,j)=>fieldLine(f,i+'.'+j)).join('')+add)}</section>`;
  }).join('')}</div>`;
}
function readField(s,f,path) {
  if (f.type==='otp')return otpCard(s,s.index+100*f.slot,f.label);
  const type=fieldTypes[f.type];
  const show=type.secret?round('extra-reveal:'+path,'eye','显示'+(f.type==='question'?'答案':'密码'),'plain',21):'';
  return `<div class="saved-field" data-saved="${path}">${fieldTypeIcon(f.type)}
    <div class="saved-content"><small>${esc(f.label)}</small><span>${esc(fieldPreview(f))}</span></div>
    ${show}${copyBtn(f.type==='question'?'答案':type.name)}</div>`;
}
function readSections(s,item) {
  return item.sections.map((part,i)=>{
    if(!part.fields.length)return '';
    const rows=part.fields.map((f,j)=>readField(s,f,i+'.'+j));
    if(!i) {
      // Keep the order chosen by the user, including multiple OTPs.
      let html='',batch='';
      const flush=()=>{
        if(batch)html+=`<div class="saved-fields">${group(batch)}</div>`;
        batch='';
      };
      rows.forEach((row,j)=>{
        if(part.fields[j].type==='otp'){flush();html+=row}
        else batch+=row;
      });
      flush();
      return html;
    }
    return `<details class="saved-fields" open>
      <summary>${esc(part.name)}${icon('down',16,2.4)}</summary>${group(rows.join(''))}
    </details>`;
  }).join('');
}

function typeMenu(s) {
  const section=s.draft.sections[s.targetSection];
  const name=section.name || s.draft.user.trim() || s.draft.title || '此账号';
  return `<p class="context-name">添加到「${esc(name)}」</p>
    <div class="type-grid">${Object.entries(fieldTypes).map(([type,info])=>
      btn('extra-new:'+type,fieldTypeIcon(type)+info.name,'type-option')).join('')}</div>
    ${btn('extra-group:new',fieldTypeIcon('group')+'<span class="grow"><b>新建组</b><small>把相关字段放在一起</small></span>'+disclosure,'new-section')}`;
}

function fieldEditor(s) {
  const f=s.fieldDraft;
  const type=fieldTypes[f.type];
  const editing=f.origin!==undefined;
  const label=input('extraLabel',f.type==='question'?'问题':'字段名称',f.label,
    f.type==='question'?defaultQuestion:'给这个字段取个名字');
  let content,tip;
  const val=f.value||'';
  if (type.secret) {
    const name=f.type==='question'?'答案':'密码';
    content=input('extraValue',name,val,'请输入示例'+name,'password',round('extra-eye','eye','显示'+name,'plain',21))+
      btn('extra-generate',icon('spark',20)+'生成随机'+name,'generate');
    tip=name+'在详情中默认隐藏，点眼睛图标可查看。';
  } else if (f.type==='otp') {
    content=input('extraValue','设置密钥',val,editing?'已设置，留空保留原值':'输入演示密钥','password')+
      btn('extra-otp',icon('timer',19)+'使用演示密钥','generate');
    tip='详情仅显示每 30 秒更新的示例验证码。请勿输入真实密钥。';
  } else if (f.type==='address') {
    content=input('extraRegion','国家或地区、省市',f.region,'例如，新加坡')+
      input('extraValue','详细地址',val,'街道、门牌或房间号')+
      input('extraPostal','邮政编码',f.postal,'可选');
  } else if (f.type==='text') {
    content=`<label class="field"><span class="grow"><small>内容</small>
      <textarea data-field="extraValue" rows="3" placeholder="输入文本" spellcheck="false">${esc(val)}</textarea></span></label>`;
  } else {
    content=input('extraValue',type.name,val,type.placeholder,f.type);
    if (f.type==='url')tip='这里只保存网址，不会改变自动填充匹配的域名。';
  }
  const pick=btn('extra-choose',icon('folder',21)+'所属组<span>'+esc(s.draft.sections[f.section].name||'未分组')+'</span>'+disclosure,'section-select');
  return `${group(label+content)}${pick}${tip?note(tip):''}
    ${editing&&f.section===f.origin?moveControls(s.draft.sections[f.origin].fields,f.moveTo??f.position,'字段'):''}
    ${action(editing?'完成':'添加'+type.name,'extra-commit')}
    ${editing?btn('extra-delete','移除字段','remove-link'):''}`;
}

function moveControls(list,index,title) {
  const start=title==='组'?1:0;
  if (list.length<=start+1)return '';
  return `<div class="move-controls"><small>第 ${index-start+1} / ${list.length-start} 项</small>
    ${index>start?btn('extra-move:-1',icon('up',17)+'上移'+title):''}
    ${index<list.length-1?btn('extra-move:1',icon('lower',17)+'下移'+title):''}
  </div>`;
}

function groupEditor(s) {
  const i=s.editSection;
  const editing=i!==-1;
  const sections=s.draft.sections;
  const name=s.sectionName;
  const ideas=['账号恢复','联系方式','项目资料'].filter(label=>!sections.some(p=>p.name===label));
  return `${group(input('extraGroup','组名',name,'例如，账号恢复'))}
    ${editing?moveControls(sections,s.moveTo??i,'组'):`<div class="name-ideas">${ideas.map(label=>btn('extra-suggest:'+label,label)).join('')}</div>`}
    ${note('组只用于整理当前账号的字段。')}
    ${action(editing?'完成':'创建组','extra-save-group')}
    ${editing?btn('extra-dissolve','解散组','remove-link'):''}`;
}

function fieldSheet(s) {
  const sections=s.draft.sections;
  switch (s.sheet) {
    case 'field-menu': return ['添加更多',typeMenu(s)];
    case 'field-edit': return [fieldTypeIcon(s.fieldDraft.type)+fieldTypes[s.fieldDraft.type].name,fieldEditor(s)];
    case 'field-choose': return ['选择所属组',group(sections.map((part,i)=>
      btn('extra-place:'+i,icon('folder',21)+esc(part.name||'未分组')+
        (s.fieldDraft.section===i?icon('check',22):''),'section-option')).join(''))+
        btn('extra-group:inside',icon('plus',19)+'新建组','text-button')];
    case 'field-group': return [s.editSection===-1?'新建组':'编辑组',groupEditor(s)];
    case 'field-delete': return ['移除字段？',
      note('保存账号后将移除「'+esc(s.fieldDraft.label)+'」。')+btn('extra-confirm-delete','移除字段','secondary destructive')];
    case 'field-dissolve': return ['解散这个组？',
      note('组内的字段将移到「未分组」，内容会保留。')+btn('extra-confirm-dissolve','解散组并保留字段','secondary destructive')];
  }
}

// The sheet edits a temporary copy. "完成" writes to the account draft only.
// Cancelling the parent editor still discards every field and group change.
function fieldInput(s,key,value) {
  if(key==='extraGroup'){s.sectionName=value;return}
  const prop={extraLabel:'label',extraValue:'value',extraRegion:'region',extraPostal:'postal'}[key];
  if (prop&&s.fieldDraft)s.fieldDraft[prop]=value;
}
function clearFieldSheet(s) {
  s.fieldDraft=null;
  s.editSection=null;
  s.groupFromEditor=false;
  s.sectionName='';
  s.moveTo=null;
}
function cancelFieldSheet(d) {
  const s=d.s;
  switch(s.sheet){
    case 'field-edit':
      if(s.fieldDraft.origin!==undefined)break;
      clearFieldSheet(s);
      return openSheet(d,'field-menu');
    case 'field-delete': case 'field-choose':return openSheet(d,'field-edit');
    case 'field-dissolve':return openSheet(d,'field-group');
    case 'field-group':
      if(s.groupFromEditor)return openSheet(d,'field-choose');
      if(s.editSection===-1)return openSheet(d,'field-menu');
  }
  closeSheet(d);
}

function updateSections(d,section,position) {
  const s=d.s;
  closeSheet(d);
  const area=d.el.querySelector('.edit-sections');
  area.outerHTML=editSections(s.draft);
  const view=d.el.querySelector('.view');
  const block=view.querySelector('[data-section="'+section+'"]');
  const row=position===undefined?block:block.querySelectorAll('.extra-line')[position];
  // Scroll only the current phone. Keep Save accessible even with long lists.
  if(row) {
    const r=row.getBoundingClientRect(),v=view.getBoundingClientRect();
    const ratio=v.width/view.clientWidth;
    if(r.bottom>v.bottom-35*ratio)view.scrollTop+=(r.bottom-v.bottom)/ratio+70;
    else if(r.top<v.top+65*ratio)view.scrollTop-=(v.top-r.top)/ratio+100;
  }
}

function saveExtra(d) {
  const s=d.s;
  const sections=s.draft.sections;
  const f=s.fieldDraft;
  const label=f.label.trim();
  const value=fieldTypes[f.type].secret?f.value:f.value.trim();
  if(!label)return toast(d,f.type==='question'?'请输入安全问题':'请填写字段名称');
  if(!value&&!(f.type==='otp'&&f.slot!==undefined))return toast(d,'请填写字段内容');
  if(f.type==='email'&&!field(d,'extraValue').validity.valid)return toast(d,'请检查电子邮件地址');
  if(f.type==='url'&&(!/^https?:\/\/\S+$/i.test(value)||!field(d,'extraValue').validity.valid))
    return toast(d,'请填写以 http 或 https 开头的完整网址');
  const saved={type:f.type,label};
  if(f.type==='otp'){
    // Keep separate demonstration counters without deriving codes from input.
    const slots=sections.flatMap(part=>part.fields).filter(x=>x.type==='otp').map(x=>x.slot);
    saved.slot=f.slot??Math.max(-1,...slots)+1;
  } else {
    saved.value=value;
    if(f.type==='address')Object.assign(saved,{region:f.region?.trim(),postal:f.postal?.trim()});
  }
  const target=sections[f.section].fields;
  if(f.origin!==undefined)sections[f.origin].fields.splice(f.position,1);
  const pos=f.origin===f.section?(f.moveTo??f.position):target.length;
  target.splice(pos,0,saved);
  updateSections(d,f.section,pos);
}

function saveSection(d) {
  const s=d.s;
  const parts=s.draft.sections;
  const name=s.sectionName.trim();
  const existing=s.editSection;
  if(!name)return toast(d,'请输入组名');
  if(name==='未分组'||parts.some((part,i)=>i!==existing&&part.name===name))return toast(d,'请使用不同的组名');
  const dest=existing<0?parts.length:(s.moveTo??existing);
  const part=existing<0?{fields:[]}:parts.splice(existing,1)[0];
  parts.splice(dest,0,{...part,name});
  if(s.groupFromEditor){
    s.fieldDraft.section=dest;
    s.groupFromEditor=false;
    return openSheet(d,'field-edit');
  }
  updateSections(d,dest);
}

function fieldAction(d,act,arg,button) {
  const s=d.s;
  const parts=s.draft?.sections;
  const f=s.fieldDraft;
  switch(act){
    case 'extra-add':
      s.targetSection=Number(arg);openSheet(d,'field-menu');break;
    case 'extra-new':
      s.fieldDraft={type:arg,label:arg==='question'?'':arg==='url'?'网址':fieldTypes[arg].name,value:'',section:s.targetSection};
      openSheet(d,'field-edit');break;
    case 'extra-edit':{
      const [origin,position]=arg.split('.').map(Number);
      s.fieldDraft={value:'',...parts[origin].fields[position],origin,position,section:origin};
      openSheet(d,'field-edit');break;
    }
    case 'extra-choose':openSheet(d,'field-choose');break;
    case 'extra-place':f.section=Number(arg);openSheet(d,'field-edit');break;
    case 'extra-suggest':field(d,'extraGroup').value=s.sectionName=arg;break;
    case 'extra-group':
      s.editSection=['new','inside'].includes(arg)?-1:Number(arg);
      s.groupFromEditor=arg==='inside';
      s.sectionName=parts[s.editSection]?.name||'';
      s.moveTo=null;
      openSheet(d,'field-group');break;
    case 'extra-eye':{
      const input=field(d,'extraValue');
      const show=input.type==='password';
      input.type=show?'text':'password';
      button.innerHTML=icon(show?'hide':'eye',21);
      button.setAttribute('aria-label',(show?'隐藏':'显示')+(f.type==='password'?'密码':'答案'));break;
    }
    case 'extra-generate':
      f.value=f.type==='question'?genValue({phrase:true,words:3}):genValue({genLen:20});
      field(d,'extraValue').value=f.value;
      if(field(d,'extraValue').type==='password')d.el.querySelector('[data-act="extra-eye"]').click();
      break;
    case 'extra-otp':
      field(d,'extraValue').value=f.value='demo-otp';
      toast(d,'已填入演示密钥');break;
    case 'extra-move':{
      const movingGroup=s.sheet==='field-group';
      if(movingGroup)s.moveTo=(s.moveTo??s.editSection)+Number(arg);
      else f.moveTo=(f.moveTo??f.position)+Number(arg);
      const holder=button.closest('.move-controls');
      holder.outerHTML=movingGroup?moveControls(parts,s.moveTo,'组'):moveControls(parts[f.origin].fields,f.moveTo,'字段');
      break;
    }
    case 'extra-commit':saveExtra(d);break;
    case 'extra-save-group':saveSection(d);break;
    case 'extra-delete':openSheet(d,'field-delete');break;
    case 'extra-confirm-delete':
      parts[f.origin].fields.splice(f.position,1);
      updateSections(d,f.origin);break;
    case 'extra-dissolve':openSheet(d,'field-dissolve');break;
    case 'extra-confirm-dissolve':{
      const [part]=parts.splice(s.editSection,1);
      parts[0].fields.push(...part.fields);
      updateSections(d,0);break;
    }
    case 'extra-reveal':{
      for(const shown of d.el.querySelectorAll('[data-act^="extra-reveal:"][aria-pressed="true"]')){
        if(shown!==button)shown.click();
      }
      const [i,j]=arg.split('.').map(Number);
      const f=selected(s).sections[i].fields[j];
      const show=button.getAttribute('aria-pressed')!=='true';
      button.setAttribute('aria-pressed',String(show));
      button.setAttribute('aria-label',(show?'隐藏':'显示')+(f.type==='question'?'答案':'密码'));
      button.innerHTML=icon(show?'hide':'eye',21);
      button.closest('.saved-field').querySelector('.saved-content span').textContent=show?f.value:hiddenValue;
      break;
    }
  }
}

