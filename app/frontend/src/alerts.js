import {InitializeNotifications,RequestNotificationAuthorization,SendNotification,EventsOn} from '../wailsjs/runtime/runtime.js';

let ready;
const pending=new Map();
let epoch=0, paused=false;
export const generation=()=>epoch;
export const available=()=>!paused && navigator.onLine;

// Keep confirmed incidents through a sleep or network outage. Discard
// unverified samples and in-flight results from the previous network.
export function watchAlerts(check){
  let onlineTimer;
  const reset=()=>{
    pending.clear();
    epoch++;
    clearTimeout(onlineTimer);
  };
  window.addEventListener('offline',reset);
  window.addEventListener('online',()=>{
    reset();
    onlineTimer=setTimeout(()=>{if(available())check()},15000);
  });
  EventsOn('monitor',signal=>{
    if(signal==='check'){
      clearTimeout(onlineTimer);
      paused=false;
      if(available())check();
    }else{
      reset();
      paused=true;
    }
  });
}
const key=id=>'vps-incident.'+id;
export function enabled(){
  try{return localStorage.getItem('vps-alerts')==='on'}catch{return false}
}
export function forgetAlert(id){
  pending.delete(id);
  localStorage.removeItem(key(id));
}
async function initialize(){
  if(!ready) ready=InitializeNotifications().catch(e=>{ready=null;throw e});
  await ready;
}
export async function configureAlerts(on,servers){
  if(on){
    await initialize();
    if(!await RequestNotificationAuthorization()) throw Error('Разрешите уведомления в настройках системы.');
  }
  localStorage.setItem('vps-alerts',on?'on':'off');
  servers.forEach(s=>forgetAlert(s.id));
}

function issue(r){
  if(r.ms==null)return 'Нет связи по SSH с этого компьютера';
  if(r.unreadable)return 'Не удалось получить отчёт';
  if(r.installed&&!r.xray)return 'Xray остановлен';
  if(r.exits?.some(x=>!x.ok))return 'Мост потерял связь с выходом';
  if([...r.problems,...r.warnings].some(s=>s.includes('PP1')))return 'Ошибка публикации подписки';
  if([...r.problems,...r.warnings].some(s=>s.includes('SNI')))return 'Проверьте SNI и сертификат';
  if(Object.values(r.metrics||{}).some(v=>v>=90))return 'Высокая нагрузка на VPS';
  return 'Проверьте состояние сервера';
}

export async function observeAlert(server,r){
  const id=server.id;
  if(!enabled() || !available() || ['none','unknown'].includes(r.level)){
    pending.delete(id);
    return;
  }
  const problem=r.level==='ok'?'':issue(r);
  const old=localStorage.getItem(key(id))||'';
  if(problem===old){ pending.delete(id);return; }
  if(problem && pending.get(id)!==problem){pending.set(id,problem);return}
  const before=epoch;
  await initialize();
  if(before!==epoch||!enabled()||!available())return;
  try{
    await SendNotification({id:'pereprava-'+id,title:'Переправа · '+server.name,
      body:problem||'Связь восстановлена. Проверка прошла успешно.'});
  }catch(error){
    // A disconnected D-Bus session must be reopened on the next check.
    if(!/Windows/i.test(navigator.userAgent))ready=null;
    throw error;
  }
  if(enabled())localStorage.setItem(key(id),problem);
  pending.delete(id);
}
