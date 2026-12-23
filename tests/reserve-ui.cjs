const assert=require('node:assert/strict');
const {chromium}=require('playwright-core');
(async()=>{const browser=await chromium.launch({channel:'msedge',headless:true});
try{const p=await browser.newPage();p.setDefaultTimeout(3000);const errors=[];p.on('pageerror',e=>errors.push(e.message));
await p.route('http://localhost/**',r=>r.fulfill({contentType:'text/html',body:'<div id="app"></div>'}));await p.goto('http://localhost/');
await p.evaluate(()=>{
window.alerts=[];
window.runtime=new Proxy({},{get:(_,key)=>async (arg,fn)=>{
 if(key==='EventsOnMultiple'&&arg==='monitor')window.monitorSignal=fn;
 if(key==='RequestNotificationAuthorization')return true;
 if(key==='SendNotification')window.alerts.push(arg);
}});
window.go={main:{App:new Proxy({
RecoveryPoints:()=>window.points||[],CreatePoint:id=>{window.points=[{key:'test.point',reason:'manual',time:1700000000000,role:'bridge',port:443,hasPP:true}]},
RestorePoint:(...params)=>{window.restore=params},
Health:id=>{
 if(id==='a'&&window.delayCheck)return new Promise(resolve=>{window.finishCheck=()=>resolve({installed:true,xray:false,ms:20,problems:['Xray'],warnings:[]})});
 if(window.down===id) throw Error('SSH offline');
 return {installed:true,problems:[],warnings:[],ms:12,xray:true,active:'primary.test',
 metrics:{cpu:23,ram:44,disk:50},reserve:{timer:true,candidates:[{name:'backup.test',ok:true,days:50}]},
 exits:id==='a'?[{name:'monitor-exit',ok:true,ms:42}]:[]};
},
ClientState:()=>({running:!!window.switchTest,os:'windows',tunReady:!window.noAdmin,tunHint:'Нужны права администратора',killSwitch:!!window.locked,saved:{link:'vless://fixture',tun:true,directSites:'example.org'}}),
ClientDisconnect:()=>{window.locked=false},
SessionHistory:clear=>{
 if(clear)window.cleared=true;
 return {events:window.cleared?[]:[{at:65000,start:1000,kind:'end',name:'Профиль семьи'}]};
},
ClientProfiles:()=>window.savedProfiles||[],
ClientProfile:(action,name,value)=>{
 if(action==='save')window.savedProfiles=[{name:value,mode:'TUN',favorite:false}];
 if(action==='favorite')window.savedProfiles[0].favorite=true;
 if(action==='connect'){
   if(window.switchTest){window.switchTest=false;throw 'Прежнее подключение восстановлено'}
   window.chosen=name;window.switchTest=true;
 }
 if(action==='delete')window.savedProfiles=[];
},
ClientConnect:r=>{if(window.failQuick)throw Error('Порт занят');window.quick=r},DeleteServer:id=>{window.removed=id},UninstallWithoutBackup:(...args)=>{window.erase=args},
ListServers:()=>[{id:'a',name:'Bridge',host:'192.0.2.10',user:'admin',port:22},{id:'b',name:'Выход',host:'b',user:'admin',port:22},{id:'offline',name:'Offline',host:'192.0.2.99'}].filter(s=>s.id!==window.removed),
Status:id=>id==='offline'?Promise.reject(Error('SSH unavailable')):({mode:id==='a'?'bridge':'exit',installed:true,xray:{active:true},memory:{},disk:{},sni:'example.org',port:443,capabilities:{simple:true,bridge:true,exit:true}}),
ExitLink:()=> 'vless://fixture',CheckReach:()=>{throw Error('SSH')},ListExits:()=>({exits:[{name:'nl',address:'b',port:443}]}),
CheckExits:()=>[{name:'nl',ok:true}],CheckSNI:(id,domain)=>({domain,verdict:'ok',checks:[],details:{tcp_ms:domain==='c.test'?5:15}}),
Reserve:(id,action,params)=>{(window.calls??=[]).push([action,...params]);return {names:action==='enable'?params:[],links:action==='follow'?['nl']:[],history:[{event:'switch',old:'old',new:'new',at:10}]}},
ChangeRole:(...args)=>{window.role=args},Uninstall:()=>{window.cleanup=true},SubscriptionPanel:()=>({active:false,installed:false})},{get:(t,k)=>async(...args)=>t[k]?t[k](...args):[]})}};
});
const fs=require('fs');const dir='app/frontend/dist/assets/';
await p.addStyleTag({path:dir+fs.readdirSync(dir).find(n=>n.endsWith('.css'))});
await p.addScriptTag({path:dir+fs.readdirSync(dir).find(n=>n.endsWith('.js'))});
async function checkLayout(){
 const issues=await p.evaluate(()=>{
   const errors=[];
   const root=document.querySelector('.overlay:last-of-type')||document;
   for(const box of root.querySelectorAll('.side,.main,.modal,.server-cards,.alert-settings,.page-title,.section-tabs,.connection-summary,.point-row,.modal-actions')){
     if(box.clientWidth && box.scrollWidth>box.clientWidth+2) errors.push('overflow '+box.className);
   }
   const buttons=[...root.querySelectorAll('button')].filter(el=>el.offsetWidth&&el.offsetHeight);
   for(const [i,el] of buttons.entries()){
     const a=el.getBoundingClientRect();
     for(const other of buttons.slice(i+1)){
       if(el.contains(other)||other.contains(el))continue;
       const b=other.getBoundingClientRect();
       if(Math.min(a.right,b.right)-Math.max(a.left,b.left)>1 &&
          Math.min(a.bottom,b.bottom)-Math.max(a.top,b.top)>1)
         errors.push('overlap '+el.innerText+' / '+other.innerText);
     }
   }
   const cards=root.querySelector('.server-cards:not(:empty)'), settings=root.querySelector('.alert-settings');
   if(cards&&settings&&settings.getBoundingClientRect().top-cards.getBoundingClientRect().bottom<16)
     errors.push('missing VPS panel gap');
   return errors;
 });
 assert.deepEqual(issues,[]);
}
const click=async t=>{await checkLayout();await p.getByText(t,{exact:true}).first().click()};
await p.setViewportSize({width:860,height:650});
await p.getByText('Быстрое подключение').waitFor();
await p.evaluate(()=>{window.noAdmin=true;window.failQuick=true});
await click('Быстрое подключение');
await p.getByText('Перезапустить от администратора').waitFor();
await p.getByText(/Порт занят/).waitFor();
await p.getByLabel('Системный прокси').check();
await click('Главная');
await p.evaluate(()=>{window.failQuick=false});
await click('Быстрое подключение');
await p.getByText('Перезапустить от администратора').waitFor();
assert.equal(await p.evaluate(()=>window.quick),undefined);
await p.evaluate(()=>{window.noAdmin=false});
await click('Подключение');
await click('Главная');
assert.equal(await p.locator('.server-card,.server-item').count(),0);
await click('История');
await p.getByText('Отключено · 1 мин 4 с').waitFor();
await click('Очистить историю');await click('Очистить');
await p.getByText('Подключений пока нет.').waitFor();
await click('Управление VPS');
for(const [width,height,colorScheme] of [[820,560,'dark'],[1100,760,'light'],[1440,900,'dark']]){
 await p.setViewportSize({width,height});await p.emulateMedia({colorScheme});await checkLayout();
 if(process.env.PP_SHOTS)await p.screenshot({path:process.env.PP_SHOTS+'/admin-'+width+'.png'});
}
await p.setViewportSize({width:860,height:650});
await p.getByRole('checkbox',{name:/Уведомлять/}).check();
await p.getByText('Уведомления включены.').waitFor();
await p.locator('.server-card').first().waitFor();
await click('Мониторинг');
await p.getByText('23%',{exact:true}).waitFor();
await p.getByText('backup.test').waitFor();
await p.getByText('42 мс',{exact:true}).waitFor();
await p.evaluate(()=>window.down='a');
await click('Проверить сейчас');
await p.getByText(/Не удалось подключиться по SSH/).first().waitFor();
assert.equal(await p.evaluate(()=>window.alerts.length),0);
await click('Проверить сейчас');
await p.waitForFunction(()=>window.alerts.length===1);
await click('Проверить сейчас');
assert.equal(await p.evaluate(()=>window.alerts.length),1);
await p.evaluate(()=>window.down='');
await click('Проверить сейчас');
await p.getByText(/2 из 5/).waitFor();
await p.waitForFunction(()=>window.alerts.length===2);
await p.getByText(/Сбои и изменения статуса · 2/).waitFor();
await p.evaluate(()=>{window.down='a';Object.defineProperty(navigator,'onLine',{configurable:true,value:false})});
await click('Проверить сейчас');
await p.getByText(/Компьютер без сети/).waitFor();
await click('Проверить сейчас');
assert.equal(await p.evaluate(()=>window.alerts.length),2);
await p.evaluate(()=>{window.down='';delete navigator.onLine});
await click('Проверить сейчас');
await p.evaluate(()=>window.delayCheck=true);
await click('Проверить сейчас');
await p.waitForFunction(()=>window.finishCheck);
await p.evaluate(()=>{window.monitorSignal('reset');window.delayCheck=false;window.finishCheck()});
await p.getByText(/Сеть изменилась/).waitFor();
await p.evaluate(()=>window.monitorSignal('check'));
await p.getByText('23%',{exact:true}).waitFor();
await p.evaluate(()=>{window.finishCheck=null;window.delayCheck=true});
await click('Проверить сейчас');
await p.waitForFunction(()=>window.finishCheck);
await p.evaluate(()=>{
 window.monitorSignal('reset');
 window.monitorSignal('check');
 window.delayCheck=false;
 window.finishCheck();
});
await p.getByText('23%',{exact:true}).waitFor();
assert.equal(await p.evaluate(()=>window.alerts.length),2);
assert(!await p.evaluate(()=>localStorage.getItem('vps-checks.a').includes('primary.test')));
await p.getByLabel('Сервер мониторинга').selectOption('b');
assert.equal(await p.getByText('monitor-exit').count(),0);
await click('Закрыть');
await click('На главную');
await click('Сохранить последнее…');await p.getByLabel('Имя профиля').fill('Дом');await click('Сохранить');
await p.getByLabel('В избранное · Дом').click();
await p.getByLabel('Убрать из избранного · Дом').waitFor();
await click('Подключить');await p.waitForFunction(()=>window.chosen==='Дом');
await click('Переключиться');
await p.locator('.modal').getByText('Переключиться',{exact:true}).click();
await p.getByText('Прежнее подключение восстановлено',{exact:true}).waitFor();
await p.getByLabel('Действия · Дом').click();
await click('Удалить');await p.locator('.modal').getByText('Удалить',{exact:true}).click();
await p.waitForFunction(()=>window.savedProfiles.length===0);
await click('Быстрое подключение');
assert.deepEqual(await p.evaluate(()=>window.quick),{link:'vless://fixture',tun:true,directSites:'example.org'});
await click('Подключение');
const guard=p.getByRole('checkbox',{name:/Kill Switch/});
await guard.check();
await p.getByLabel('Системный прокси').check();
assert.ok(await guard.isHidden());
await p.getByLabel('Весь трафик (TUN)').check();
assert.ok(await guard.isChecked());
await p.evaluate(()=>{window.locked=true});
await click('Подключиться');
await p.getByText('Сеть заблокирована',{exact:true}).waitFor();
assert.equal(await p.evaluate(()=>window.quick.killSwitch),true);
await click('Отключить VPN и снять блокировку');
await p.waitForFunction(()=>window.locked===false);
await click('Управление VPS');
await p.locator('.server-item').filter({hasText:'Offline'}).click();
await p.getByText(/SSH unavailable/).first().waitFor();
await click('Убрать из списка');await click('Убрать');
await p.waitForFunction(()=>window.removed==='offline');
if(process.env.PP_SHOTS)await p.screenshot({path:process.env.PP_SHOTS+'/home.png'});
await click('Копии');await click('Создать копию');await click('Восстановить…');await click('Отмена');
assert.equal(await p.evaluate(()=>window.restore),undefined);
await click('Восстановить…');await click('Восстановить');
await p.waitForFunction(()=>window.restore);
assert.deepEqual(await p.evaluate(()=>window.restore),['a','test.point']);
await click('Операции');await p.getByText(/Восстановление VPS/).waitFor();
const open=async()=>{await p.locator('.server-item').filter({hasText:'Bridge'}).click();await click('Обслуживание');await click('Роль и очистка VPS')};
await p.locator('.server-item').filter({hasText:'Bridge'}).click();
await p.locator('.section-tabs').getByText('Копии').click();
await p.getByText('Восстановить…',{exact:true}).waitFor();
if(process.env.PP_SHOTS)await p.screenshot({path:process.env.PP_SHOTS+'/points.png'});
assert.equal(await p.evaluate(()=>document.querySelector('.main').scrollWidth>document.querySelector('.main').clientWidth),false);
await click('Резерв SNI');
await click('Автоподбор из разрешённых доменов');
await p.locator('textarea[aria-label]').fill('b.test c.test d.test');await click('Подобрать из списка');
await p.waitForFunction(()=>document.querySelector('[aria-label="Резерв 1"]').value==='c.test');
await click('Включить резерв');await click('Применить');await click('История · 1');
assert.match(await p.locator('.reserve').innerText(),/old → new/);
await click('Привязать');await click('Связать');await click('Отвязать');await p.getByRole('button',{name:'Отвязать',exact:true}).last().click();
assert.deepEqual(await p.evaluate(()=>window.calls),[['status'],['enable','example.org','c.test','b.test'],['follow','nl','b'],['unfollow','nl']]);
await click('Обслуживание');await click('Роль и очистка VPS');await click('Очистить VPS…');await click('Отмена');
assert.equal(await p.evaluate(()=>!!window.cleanup),false);
await click('Изменить роль…');await p.getByPlaceholder('example.com',{exact:true}).fill('valid.test');
await p.getByRole('button',{name:'Проверить',exact:true}).last().click();
await click('Установить');await click('Снять старую роль и установить новую');
await p.waitForFunction(()=>window.role);assert.deepEqual((await p.evaluate(()=>window.role)).slice(0,4),['a','bridge','simple','valid.test']);
await open();await click('Очистить VPS…');await click('Без резервной копии');
const address=p.getByLabel('Подтвердите адрес VPS');
await address.fill('wrong');assert.ok(await p.getByText('Очистить без копии',{exact:true}).isDisabled());
await address.fill('192.0.2.10');await click('Очистить без копии');
await p.waitForFunction(()=>window.erase);
assert.deepEqual(await p.evaluate(()=>window.erase),['a','192.0.2.10']);
await p.reload();
await p.evaluate(()=>{
 window.runtime=new Proxy({},{get:()=>()=>{}});
 window.go={main:{App:new Proxy({},{get:(_,key)=>async()=>key==='ClientState'?{saved:{}}:[]})}};
});
await p.addScriptTag({path:dir+fs.readdirSync(dir).find(n=>n.endsWith('.js'))});
await click('Подключение');
await p.getByPlaceholder(/pp1=/).waitFor();
assert.equal(await p.getByText('Из панели · автообновление ссылки').count(),0);
assert.deepEqual(errors,[]);console.log('PASS profiles, simple mode, quick connect, offline removal, reserve, links, history, cleanup, change role');
}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1})
