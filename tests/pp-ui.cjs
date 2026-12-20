// Run with playwright-core and an installed Chromium browser. No real SSH or clipboard.
const { chromium } = require('playwright-core');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const js = fs.readFileSync('app/frontend/src/main.js','utf8');
const section = (start,end) => js.slice(js.indexOf(start),js.indexOf(end,js.indexOf(start)+1));
async function main(){
 const browser=await chromium.launch({executablePath:process.env.PP_BROWSER, headless:true});
 try {
  const page=await browser.newPage({viewport:{width:830,height:730}});
  const errors=[];
  page.on('pageerror', e=>errors.push(String(e)));
  page.setDefaultTimeout(5000);
  await page.setContent('<html lang="ru"><body><main></main></body></html>');
  await page.addStyleTag({path:'app/frontend/src/style.css'});
  await page.addScriptTag({content:[
   section('function h(tag','// Диалог смены SNI'),
   section('function subscriptionsPanel','function renderServerBody'),
   section('async function showLink','const DISABLED_NAMES'),
   section('function usersPanel','// --- Встроенный клиент'),
   `
   const beginOperation=()=>()=>{}, viewing=()=>false;
   let current={installed:false}, issued=0;
   const server={id:'a',host:'192.0.2.1',name:'test'};
   const formatBytes=n=>String(n);
   const ListUsers=async()=>[{name:'alice',link:'fixture',total:0}];
   const InstallSubscriptions=async(id,domain,port,fw)=>{
     if(domain!==window.expectedHost||port!==8443||!fw)throw Error('wrong settings');
     current={installed:true,active:true,reachable:true,ipMode:domain==='1.1.1.1',renewal:{time:1,ok:false},
       expires:new Date(Date.now()+4*86400000).toISOString(),base:'https://'+domain+':8443',host:server.host,users:{}};
   };
   const ClipboardSetText=async link=>window.copied=link;
   const QRCode=async link=>'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg"/>';
   const SubscriptionPanel=async(id,action,user)=>{
     if(action==='sync'){
       current.checked=window.partial?200:100;
       current.failed=window.partial?['alice']:[];
       if(window.partial) current.lastSuccess=100;
     }
     if(action==='renew') current.renewal={time:2,ok:true};
     if(action==='revoke') delete current.users[user];
     if(['issue','reissue','show'].includes(action)) {
       if (action!=='show')issued++;
       current.users[user]=true;
       return {source:'https://profiles.example.org:8443/test.pp#pp1='+issued};
     }
     return current;
   };
   window.mount=(host)=>{
     current={installed:false};
     window.expectedHost=host;
     const feeds=subscriptionsPanel(server,{public_ip:'1.1.1.1'},false);
     document.querySelector('main').replaceChildren(usersPanel(server,{},feeds),feeds.panel);
   };
   window.mount('1.1.1.1');
   `
  ].join('\n')});
  const click=name=>page.getByRole('button',{name,exact:true}).click();
  assert.ok(await page.getByLabel('По IP без домена').isChecked());
  assert.equal(await page.getByPlaceholder('Публичный IPv4').inputValue(),'1.1.1.1');
  await click('Установить и настроить HTTPS');
  await click('Установить');
  await page.getByText('https://1.1.1.1:8443').waitFor();
  await page.getByText(/Ошибка автопродления/).waitFor();
  await click('Проверить продление');
  await page.getByText(/Ошибка автопродления/).waitFor({state:'detached'});
  assert.doesNotMatch(await page.locator('.pp-panel').textContent(),/false|undefined|null/);
  await click('Обновить подписки сейчас');
  await page.getByText('Нет подписок для обновления.').waitFor();
  await page.evaluate(()=>window.mount('profiles.example.org'));
  await page.getByLabel('По домену').check();
  await page.getByPlaceholder('profiles.example.org').fill('profiles.example.org');
  await click('Установить и настроить HTTPS');
  await click('Установить');
  await page.getByText('HTTPS доступен').waitFor();
  await click('Подписка');
  await click('Выпустить подписку');
  await page.getByAltText('QR-код ссылки').waitFor();
  await click('Копировать');
  assert.match(await page.evaluate(()=>window.copied),/pp1=1$/);
  await click('Закрыть');
  await click('Обновить подписки сейчас');
  await page.getByText('Обновлено подписок — 1 из 1.').waitFor();
  const success=page.getByText(/Последнее успешное обновление/);
  const before=await success.textContent();
  assert.doesNotMatch(before,/нет данных/);
  await page.evaluate(()=>window.partial=true);
  await click('Обновить подписки сейчас');
  await page.getByText(/Обновлено подписок — 0 из 1.*alice/).waitFor();
  assert.equal(await success.textContent(),before);
  await page.evaluate(()=>window.partial=false);
  await click('Обновить подписки сейчас');
  await click('Управлять');
  await click('Перевыпустить');
  await click('Перевыпустить');
  await click('Копировать');
  assert.match(await page.evaluate(()=>window.copied),/pp1=2$/);
  await click('Закрыть');
  await click('Управлять');
  await click('Отозвать');
  await click('Отозвать');
  await page.getByText('Подписка отозвана.').waitFor();
  assert.equal(await page.locator('.pp-entry').count(),0);
  assert.deepEqual(errors,[]);
  console.log('PASS: IP default, domain setup, user card, QR, copy, reissue and revoke');
 } finally {await browser.close()}
}
main().catch(e=>{console.error(e);process.exitCode=1});
