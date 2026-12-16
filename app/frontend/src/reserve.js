// Ranking only uses domains supplied or explicitly allowed by the administrator.
export function rankCandidates(active, reports) {
  const available = reports.filter(r => ['ok','warn'].includes(r.verdict) && r.domain);
  const score = r => (r.verdict === 'warn' ? 100000 : 0) + (r.details?.tcp_ms ?? 99999);
  const ranked = [...new Set(available.sort((a,b)=>score(a)-score(b)).map(r=>r.domain))];
  if (!ranked.includes(active)) throw Error('Текущий SNI не прошёл проверку. Сначала смените его в обслуживании.');
  const result = [active, ...ranked.filter(n=>n!==active).slice(0,2)];
  if (result.length !== 3) throw Error('Нужны два доступных резервных домена. Дополните список и повторите проверку.');
  return result;
}

export function reservePanel(server, st, api) {
  const {h, Reserve, CheckSNI, ListExits, confirmDialog, beginOperation, withHost, servers, msg} = api;
  const id = server.id;
  const section = h('details',{class:'reserve'});
  const summary = h('summary',{},'Резерв SNI');
  const content = h('div',{class:'panel'});
  const message = h('p',{role:'status'});
  const stamp = t => t ? new Date(t*1000).toLocaleString('ru-RU') : 'нет проверки';
  const btn = (label, onclick, primary=false) => h('button',{onclick,class:primary?'primary':''},label);
  const call = (action, ...args) => Reserve(id,action,args);
  let busy = false, loaded = false;
  async function run(label, task, passive=false) {
    if (busy) return;
    const finish = passive ? ()=>{} : beginOperation(id,'reserve',label);
    if (!finish) { message.textContent='Дождитесь завершения операции и обновите данные.'; return; }
    busy=true; content.inert=true; message.className='hint'; message.textContent=label;
    try {
      const result = await task();
      if (result) await draw(result);
      loaded=true;
      message.textContent=passive?'':'Готово';
      finish();
    } catch(e) {
      message.className='error'; message.textContent=msg(e); finish(e);
    } finally {busy=false;content.inert=false;}
  }
  const reload = () => run('Загружаем состояние резерва…',()=>call('status'),true);
  async function draw(data) {
    const active = data.active || st.sni;
    const names = [active,...(data.names || st.server_names || []).filter(n=>n!==active)];
    const enabled = !!data.names?.length;
    summary.textContent='Резерв SNI · '+(enabled?'включён':'выключен');
    const box = h('div');
    if(data.timer===false) box.append(h('p',{class:'error'},'Таймер на VPS не запущен. Сохраните настройки резерва или повторите привязку выхода.'));
    if (!st.bridge_user) {
      const rows = [0,1,2].map(i=>h('input',{value:names[i]||'',readOnly:i===0,placeholder:'example.org','aria-label':i?'Резерв '+i:'Активный SNI'}));
      const info = rows.map(()=>h('small'));
      const check = (i,value) => {
        info[i].className = !value?'hint':value.ok?'pass':'fail';
        info[i].textContent = value ? (value.ok?'Доступен':'Недоступен')+' · '+stamp(value.at) : 'Не проверен';
      };
      rows.forEach((row,i)=>{
        const update=()=>check(i,data.checks?.[row.value]);
        row.addEventListener('input',update); update();
        box.append(h('label',{class:'reserve-line'},h('b',{},i?'Резерв '+i:'Активный'),row,info[i]));
      });
      const pool=h('textarea',{rows:2,placeholder:'Дополнительные домены через пробел или запятую','aria-label':'Дополнительные домены'});
      const report=h('div',{class:'hint'});
      const auto=btn('Подобрать из списка',()=>run('Проверяем домены с VPS…',async()=>{
        const list=[...new Set([...rows.map(r=>r.value),...(st.server_names||[]),...pool.value.split(/[\s,;]+/)].map(s=>s.trim().toLowerCase()).filter(Boolean))];
        if(list.length<3 || list.length>10) throw Error('Укажите от 3 до 10 разных доменов с учётом активного.');
        const results=[];
        for(const n of list){
          message.textContent='Проверяем '+n+' · '+(results.length+1)+' из '+list.length;
          results.push(await CheckSNI(id,n));
        }
        report.textContent=results.map(r=>r.domain+' — '+(r.verdict==='fail'?'недоступен':(r.details?.tcp_ms ?? '—')+' мс')).join(' · ');
        const best=rankCandidates(active,results);
        best.forEach((n,i)=>{rows[i].value=n;check(i,{ok:true,at:Date.now()/1000});});
      }));
      box.append(h('details',{},h('summary',{},'Автоподбор из разрешённых доменов'),
        h('p',{class:'hint'},'Укажите свои домены. Из них и уже разрешённых имён выберем два резерва по результатам TLS и задержке. Активный останется первым.'),
        pool,auto,report));
      box.append(h('div',{class:'row'},btn(enabled?'Сохранить резерв':'Включить резерв',async()=>{
        if(await confirmDialog('Настроить резерв SNI?', 'На VPS обновится exitctl и включится таймер. После двух сбоев смена SNI может прервать открытые соединения.','Применить'))
          run('Настройка резерва',()=>call('enable',...rows.map(r=>r.value.trim().toLowerCase())));
      },true),enabled && btn('Проверить все',()=>run('Проверка трёх SNI',()=>call('check'))),
      enabled && btn('Отключить',async()=>{
        if(await confirmDialog('Отключить резерв?', 'Текущий SNI и привязки выходов сохранятся.','Отключить')) run('Отключение резерва',()=>call('disable'));
      })));
      if(enabled) box.append(h('p',{class:'hint'},'Сбоев подряд: '+(data.failures||0)+' из 2'+(data.until>Date.now()/1000?' · Пауза до '+stamp(data.until):'')));
      if(data.pending) box.append(h('p',{class:'warn'},'Ожидается повторная публикация PP1.'));
    } else box.append(h('p',{},'Резерв входного SNI недоступен, пока выход открыт для клиентов.'));
    if(st.mode==='bridge'){
      const exits=(await ListExits(id)).exits||[];
      box.append(h('h3',{},'Связанные выходы'));
      for(const name of new Set([...exits.map(e=>e.name),...(data.links||[])])){
        const exit=exits.find(e=>e.name===name);
        const linked=data.links?.includes(name);
        const select=h('select',{'aria-label':'Сервер для '+name},h('option',{value:''},'Выберите сервер выхода'),
          servers.filter(s=>s.id!==id).map(s=>h('option',{value:s.id},s.name+' · '+(s.clientHost||s.host))));
        const matches=servers.filter(s=>s.id!==id&&(s.clientHost||s.host)===exit?.address);
        if(matches.length===1) select.value=matches[0].id;
        box.append(h('div',{class:'row'},h('b',{},name+(linked?' · связан':'')),exit&&select,
          exit&&btn(linked?'Привязать заново':'Привязать',async()=>{
            const source=servers.find(s=>s.id===select.value);
            if(!source){message.textContent='Выберите сервер выхода.';return;}
            if(await confirmDialog('Связать выход с мостом?', 'Сервер «'+source.name+'» выдаст подписку PP1 выхода, если её ещё нет. Ссылка будет передана на «'+server.name+'» для обновления '+name+'.','Связать'))
              run('Привязка '+name,()=>withHost(source.id,()=>call('follow',name,source.id)));
          }),linked&&btn('Отвязать',async()=>{
            if(await confirmDialog('Отвязать '+name+'?', 'Текущий выход сохранится. Подписка на сервере останется действующей.','Отвязать')) run('Отвязка '+name,()=>call('unfollow',name));
          })));
      }
      if(!exits.length) box.append(h('p',{class:'hint'},'Сначала добавьте выход в разделе «Выходы».'));
    }
    const labels={switch:'Смена SNI',rollback:'Откат',outage:'Нет доступных целей',bridge:'Обновление выхода',enable:'Резерв настроен',disable:'Отключение',follow:'Привязка',unfollow:'Отвязка'};
    const events=(data.history||[]).slice().reverse();
    box.append(h('details',{},h('summary',{},'История · '+events.length),!events.length&&'Событий пока нет',
      ...events.map(e=>h('p',{},stamp(e.at)+' · '+(labels[e.event]||e.event)+' '+(e.name||'')+' '+[e.old,e.new].filter(Boolean).join(' → ')))));
    content.replaceChildren(box);
  }
  section.append(summary,content,message,btn('Обновить состояние',reload));
  section.addEventListener('toggle',()=>{if(section.open&&!loaded)reload();});
  return section;
}
