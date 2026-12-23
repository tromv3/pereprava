import './style.css';
import {enabled, configureAlerts, observeAlert, forgetAlert, watchAlerts, generation, available} from './alerts';
import {reservePanel} from './reserve';
import {
  InstallSubscriptions, SubscriptionPanel, Reserve, ChangeRole, RecoveryPoints, CreatePoint, RestorePoint, UninstallWithoutBackup,
  AddDirect, AddExit, AddUser, AllowBridgeOnExit, BackupServer, ChooseBackupOpen, ChooseBackupSave, AutoExit, ChangeBuiltin, CheckExits, CheckReach, CheckSNI, DeleteServer, ExitLink, Health, Install, ListBuiltin, ListExits,
  ListServers, ListUsers, QRCode, RemoveExit, RemoveUser, SaveServer, ScanSNI, SetSNI, Status, TrustServer, Uninstall, UpdateExitSNI, InterfacePlan, InterfaceState, InterfaceTrial, InterfaceConfirm, InterfaceReset,
  CloseExit, InspectBackup, ListDirect, MigrateUsers, OpenExit, RemoveDirect, ResetUserTraffic, RestoreBackup, SetCountry, SetUserEnabled, SetUserLimit,
  LatestXray, UpdateGeodata, UpdateTool, UpdateXray, UseExit,
  SessionHistory, ClientConnect, ClientDisconnect, ClientEnableTUN, ClientState, ClientProcesses, ClientProfiles, ClientProfile,
  ChooseGeoFiles, ChooseXrayFile, ImportXray, UpdateGeodataFromFiles, UpdateXrayFromFile,
} from '../wailsjs/go/main/App';
import { ClipboardSetText, EventsOn, WindowSetTitle } from '../wailsjs/runtime/runtime';

const root = document.getElementById('app');
const state = { servers: [], selected: null, view: 'empty', editing: null, health: {}, healthRunning: false, client: null };
let logTarget = null;

// Весь текст попадает в страницу через textContent: данные с серверов разметкой не становятся.
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled') el[k] = Boolean(v);
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
}

function modal(build) {
  return new Promise((resolve) => {
    const close = (v) => { overlay.remove(); resolve(v); };
    const overlay = h('div', { class: 'overlay' }, h('div', { class: 'modal' }, build(close)));
    document.body.append(overlay);
  });
}

function confirmDialog(title, text, okLabel = 'Продолжить', extra = null) {
  return modal((close) => [
    h('h3', {}, title), h('p', {}, text), extra,
    h('div', { class: 'modal-actions' },
      h('button', { onclick: () => close(false) }, 'Отмена'),
      h('button', { class: 'primary', onclick: () => close(true) }, okLabel)),
  ]);
}

const msg = (e) => String(e && e.message ? e.message : e);

// Диалог смены SNI: автопоиск в подсети сервера или ручной ввод.
// Возвращает { domain, keepOld } или null. keepOld сохраняет разрешённые имена, не гарантирует связь.
function changeSniDialog(server, st) {
  return modal((close) => {
    const role = st.mode === 'exit' ? 'exit' : st.mode === 'simple' ? '' : 'bridge';
    const manual = h('input', { type: 'text', placeholder: 'или укажите вручную: www.example.com',
      autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', style: 'margin-top:10px' });
    const scanBtn = h('button', { class: 'primary' }, 'Подобрать автоматически');
    const scanHint = h('p', { class: 'hint', style: 'margin-top:6px' },
      'Обходит до 253 соседних адресов в подсети сервера (до нескольких минут) и проверяет их TLS-сертификаты. Скан чужих адресов может вызвать жалобу хостера.');
    const results = h('div', { style: 'margin-top:8px' });
    const keepOld = h('input', { type: 'checkbox', checked: true, style: 'width:auto;margin-right:6px' });
    const err = h('p', { class: 'fail', style: 'min-height:1.2em;margin:6px 0 0' });
    let scanned = null; // домен, выбранный сканом
    const renderCandidates = (rep) => {
      scanned = null;
      const candidates = rep.candidates || [];
      if (!candidates.length) {
        results.replaceChildren(h('div', { class: 'error' },
          `В подсети ${rep.subnet} подходящих доменов нет (отброшено имён: ${(rep.rejected || []).length}). Укажите свой домен вручную.`));
        return;
      }
      scanned = candidates[0].domain;
      const items = candidates.map((c, i) => {
        const radio = h('input', { type: 'radio', name: 'sni-pick', checked: i === 0 });
        const box = h('label', { class: `candidate${i === 0 ? ' selected' : ''}` }, radio,
          h('b', {}, c.domain), ` — оценка ${c.score}, ${c.ip}`,
          h('ul', {}, c.reasons.map((r) => h('li', {}, r))));
        radio.addEventListener('change', () => {
          results.querySelectorAll('.candidate').forEach((n) => n.classList.remove('selected'));
          box.classList.add('selected');
          scanned = c.domain;
        });
        return box;
      });
      results.replaceChildren(...items);
    };
    scanBtn.addEventListener('click', async () => {
      const ok = await confirmDialog('Просканировать соседние адреса?',
        'Приложение обойдёт до 253 соседних адресов в подсети сервера и прочитает их TLS-сертификаты. Это занимает до нескольких минут. Скан чужих адресов может вызвать жалобу хостера.',
        'Сканировать');
      if (!ok) return;
      err.textContent = '';
      scanned = null;
      results.replaceChildren(h('p', { class: 'hint' }, 'Сканирую подсеть сервера...'));
      scanBtn.disabled = true;
      try {
        renderCandidates(await ScanSNI(server.id, role));
      } catch (e) {
        results.replaceChildren();
        err.textContent = msg(e);
      } finally {
        scanBtn.disabled = false;
      }
    });
    const ok = () => {
      const d = manual.value.trim().toLowerCase() || scanned;
      if (!d) { err.textContent = 'Выберите кандидата или укажите домен вручную.'; return; }
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d)) {
        err.textContent = 'Укажите доменное имя, например www.example.com.';
        return;
      }
      close({ domain: d, keepOld: keepOld.checked });
    };
    manual.addEventListener('keydown', (e) => { if (e.key === 'Enter') ok(); });
    return [
      h('h3', {}, 'Сменить SNI'),
      h('p', {}, `Сейчас: ${sniText(st)}. Укажите домен, под который будет маскироваться соединение.`),
      scanBtn, scanHint, results, manual,
      h('label', { style: 'cursor:pointer;display:block;margin-top:10px' }, keepOld, 'Сохранить прежние SNI в разрешённом списке'),
      h('p', { class: 'hint' },
        'Старые имена останутся разрешёнными, но связь по старым ссылкам нужно проверить отдельно. Удалить их можно позже, выбрав текущий домен без галки. '
        + 'Домен проверится перед применением (TLS 1.3, h2, сертификат, HTTP): если не подходит, ничего не изменится. '
        + 'UUID и ключи Reality останутся прежними. Если галку снять — старые ссылки перестанут работать сразу.'),
      err,
      h('div', { class: 'modal-actions' },
        h('button', { onclick: () => close(null) }, 'Отмена'),
        h('button', { class: 'primary', onclick: ok }, 'Сменить')),
    ];
  });
}

// После смены SNI на выходе мост хранит прежний serverName: предложить обновить его.
function bridgeUpdateDialog(servers, domain) {
  return modal((close) => {
    const sel = h('select', {}, servers.map((s) => h('option', { value: s.id }, `${s.name} (${s.host})`)));
    const exitSel = h('select', { disabled: true }, h('option', {}, 'загрузка...'));
    const err = h('p', { class: 'fail', style: 'min-height:1.2em;margin:6px 0 0' });
    let requestID = 0;
    const loadExits = async () => {
      const id = ++requestID;
      const bridgeID = sel.value;
      exitSel.disabled = true;
      exitSel.replaceChildren(h('option', {}, 'загрузка...'));
      err.textContent = '';
      try {
        const rep = await ListExits(bridgeID);
        if (id !== requestID) return;
        const rows = (rep && rep.exits) || [];
        if (!rows.length) {
          exitSel.replaceChildren(h('option', { value: '' }, 'на этом сервере нет выходов'));
          return;
        }
        exitSel.replaceChildren(...rows.map((r) => h('option', { value: r.name }, `${r.name} — ${r.address}:${r.port}${r.sni ? ` · SNI: ${r.sni}` : ''}`)));
        exitSel.disabled = false;
      } catch (e) {
        if (id !== requestID) return;
        exitSel.replaceChildren(h('option', { value: '' }, 'не удалось узнать выходы'));
        err.textContent = msg(e);
      }
    };
    sel.addEventListener('change', loadExits);
    loadExits();
    const ok = () => {
      if (exitSel.disabled || !exitSel.value) {
        err.textContent = 'Выберите выход на мосту или нажмите «Позже».';
        return;
      }
      close({ bridgeID: sel.value, name: exitSel.value });
    };
    return [
      h('h3', {}, 'Обновить мост'),
      h('p', {}, `SNI выхода изменён на ${domain}. Выберите мост, который ходит на этот выход, и выход на нём: в нём поменяется только sni (serverName). UUID и ключи Reality останутся прежними.`),
      h('label', { class: 'field' }, h('span', {}, 'Мост'), sel),
      h('label', { class: 'field', style: 'margin-top:8px' }, h('span', {}, 'Выход на нём'), exitSel),
      err,
      h('div', { class: 'modal-actions' },
        h('button', { onclick: () => close(null) }, 'Позже'),
        h('button', { class: 'primary', onclick: ok }, 'Обновить')),
    ];
  });
}

async function offerBridgeUpdate(exitServer, domain) {
  const others = state.servers.filter((s) => s.id !== exitServer.id);
  if (!others.length) return;
  const pick = await bridgeUpdateDialog(others, domain);
  if (!pick) return;
  try {
    await UpdateExitSNI(pick.bridgeID, pick.name, domain);
    await confirmDialog('Настройки проверены', `Выход «${pick.name}» на мосту обновлён: serverName теперь ${domain}. Проверьте доступность выхода и клиентское подключение.`, 'Понятно');
  } catch (e) {
    await confirmDialog('Не удалось обновить мост', `${msg(e)}\n\nОбновите вручную в консоли моста: exitctl exit sni ${pick.name} ${domain}`, 'Понятно');
  }
}

function passwordDialog(title, text, confirm, extra = null) {
  return modal((close) => {
    const pw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'пароль' });
    const pw2 = confirm ? h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'ещё раз', style: 'margin-top:6px' }) : null;
    const err = h('p', { class: 'fail', style: 'min-height:1.2em;margin:6px 0 0' });
    const ok = () => {
      if (pw.value.length < 8) { err.textContent = 'Пароль должен быть не короче 8 символов.'; return; }
      if (confirm && pw.value !== pw2.value) { err.textContent = 'Пароли не совпадают.'; return; }
      close(pw.value);
    };
    return [h('h3', {}, title), h('p', {}, text), pw, pw2, extra, err,
      h('div', { class: 'modal-actions' },
        h('button', { onclick: () => close(null) }, 'Отмена'),
        h('button', { class: 'primary', onclick: ok }, 'Продолжить'))];
  });
}

// Подтверждение ключа сервера при первом подключении, затем повтор действия.
async function withHost(id, action) {
  try {
    return await action();
  } catch (e) {
    const m = msg(e);
    if (m.startsWith('UNKNOWN_HOST:')) {
      const [keyType, fp] = m.slice('UNKNOWN_HOST:'.length).split(' ');
      const ok = await confirmDialog('Новый сервер',
        'Приложение подключается к этому серверу впервые. Если можете, сравните отпечаток с тем, что показывает панель хостера. Отпечаток должен быть того же типа: у сервера обычно несколько ключей, и у каждого свой отпечаток.',
        'Доверять', h('p', { class: 'mono' }, `${keyType}\n${fp}`));
      if (!ok) throw new Error('Подключение отменено: ключ сервера не подтверждён.');
      await TrustServer(id, fp);
      delete state.health[id];
      await refreshServers();
      return action();
    }
    if (m.startsWith('HOST_KEY_CHANGED:')) {
      throw new Error('Ключ сервера изменился, подключение остановлено. Если вы не переустанавливали сервер, это может быть перехват. '
        + 'Если переустанавливали, удалите сервер из приложения и добавьте заново.\nНовый отпечаток: '
        + m.slice('HOST_KEY_CHANGED:'.length));
    }
    throw e;
  }
}

async function refreshServers() {
  state.servers = (await ListServers()) || [];
}

function formatBytes(n) {
  if (n === null || n === undefined) return '—';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let v = n, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

function formatUptime(s) {
  if (s === null || s === undefined) return '—';
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d} д ${hh} ч` : `${hh} ч ${m} мин`;
}

const HEALTH_EVERY_MS = 5 * 60 * 1000;
const HEALTH_TITLES = { ok: 'проблем нет', warn: 'есть предупреждения', fail: 'есть проблемы', none: 'не настроен', unknown: 'не проверен' };
const timeStr = (d) => d.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });

const checking = new Map();
const historyKey = id => 'vps-checks.' + id;
const stamp = t => new Date(t).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
const latency = ms => Number.isFinite(ms) ? ms+' мс' : '—';

function readSamples(id) {
  try {
    const rows = JSON.parse(localStorage.getItem(historyKey(id)) || '[]');
    return rows.filter(r => r && r.t >= Date.now()-7*86400000 && r.t <= Date.now() && Object.hasOwn(HEALTH_TITLES,r.level));
  } catch { return []; }
}

function recordSample(id, report) {
  if (report.level === 'unknown') return;
  const causes = [];
  if (report.ms == null) causes.push('SSH');
  if (report.unreadable) causes.push('отчёт');
  if (report.installed && !report.xray) causes.push('Xray');
  if (report.exits?.some(x=>!x.ok)) causes.push('выходы');
  if (report.sni?.ok === false || report.reserve?.timer === false || report.reserve?.candidates?.some(x=>!x.ok)
      || [...report.problems,...report.warnings].some(t=>t.includes('SNI'))) causes.push('SNI');
  for (const [k,v] of Object.entries(report.metrics || {})) if(v>=90) causes.push(k.toUpperCase());
  if (!causes.length && ['warn','fail'].includes(report.level)) causes.push('конфигурация или сеть');
  const rows = readSamples(id);
  rows.push({t:Date.now(),level:report.level,ms:report.ms??null,reason:causes.join(', ')});
  try { localStorage.setItem(historyKey(id),JSON.stringify(rows.slice(-2200))); }
  catch { report.storageError = true; }
}

function forgetSamples(id) {
  delete state.health[id];
  try {forgetAlert(id)} catch {}
  try { localStorage.removeItem(historyKey(id)); } catch {}
}

function historyPanel(id) {
  const rows = readSamples(id);
  if (!rows.length) return h('small',{},'История появится после проверки.');
  const up = rows.filter(r=>Number.isFinite(r.ms)).length;
  const events = rows.filter((r,i)=>i===0 ? r.reason : r.level!==rows[i-1].level || r.reason!==rows[i-1].reason);
  const describe = r => [stamp(r.t), HEALTH_TITLES[r.level], r.reason, latency(r.ms)].filter(Boolean).join(' · ');
  return h('section',{class:'monitor-history'},
    h('strong',{},'Успешные входы по SSH · '+up+' из '+rows.length+' ('+Math.round(1000*up/rows.length)/10+'%)'),
    h('div',{class:'monitor-strip'},rows.slice(-60).map(r=>h('span',{class:'dot-'+r.level,title:describe(r)}))),
    h('small',{},'До 60 последних проверок, новые справа. Статистика за 7 дней, только пока клиент открыт.'),
    events.length>0 && h('details',{},h('summary',{},'Сбои и изменения статуса · '+events.length),
      events.length>50 && h('small',{},'Показаны последние 50 изменений'),
      events.slice(-50).reverse().map(r=>h('div',{},describe(r)))));
}

function monitorBody(id) {
  const r = state.health[id], busy=checking.has(id);
  const line = (name,value)=>h('div',{class:'monitor-line'},h('span',{},name),h('strong',{},value));
  const box=h('div',{class:'monitor-body','data-monitor':id},
    h('div',{class:'monitor-line'},h('span',{},h('span',{class:'dot dot-'+(r?.level||'unknown')}),
      r ? HEALTH_TITLES[r.level]+' · '+stamp(r.at) : 'Нет данных'),
      h('button',{disabled:busy,onclick:()=>checkHealth(id)},busy?'Проверяем…':'Проверить сейчас')));
  if(r) {
    for(const text of [...r.problems,...r.warnings]) box.append(h('div',{class:'notice'+(r.level==='fail'?' notice-bad':'')},text));
    if(r.ms!=null) box.append(line('ПК → VPS · TCP до SSH',latency(r.ms)));
    if(r.metrics) box.append(h('div',{class:'monitor-metrics'},
      [['cpu','Процессор'],['ram','Память'],['disk','Диск /']].map(([key,title])=>{
        const v=r.metrics[key];
        return h('div',{},h('small',{},title),h('strong',{},v==null?'—':v+'%'),
          v!=null && h('meter',{min:0,max:100,low:90,high:97,optimum:0,value:v,'aria-label':title}));
      })));
    if(r.installed) {
      box.append(line('Xray',r.xray?'Работает':'Остановлен'),h('small',{},r.version||''),
        line('Активный SNI',r.active||'—'));
      if(r.sni) box.append(line('TLS',r.sni.ok ? (r.sni.days_left==null?'Нет срока':'Сертификат · '+r.sni.days_left+' дн.'):'Ошибка'));
      const reserve=r.reserve;
      box.append(line('Резерв SNI',!reserve?'Не настроен':reserve.error?'Нет данных':reserve.timer?'Таймер работает':'Таймер выключен'));
      if(reserve?.linked) box.append(line('Связанные выходы PP1',String(reserve.linked)));
      for(const c of reserve?.candidates||[]) box.append(line(c.name,c.ok?'TLS · '+c.days+' дн.':'Ошибка TLS'));
      if(r.exits?.length) {
        box.append(h('b',{},'Мост → выходы · TCP'));
        for(const x of r.exits) box.append(line(x.name,x.ok?latency(x.ms):'Нет связи'));
      }
    }
    if(r.storageError) box.append(h('small',{},'Не удалось сохранить историю.'));
  }
  box.append(historyPanel(id));
  return box;
}

function openMonitor(id) {
  return modal(close=>{
    const pick=h('select',{'aria-label':'Сервер мониторинга'},state.servers.map(s=>h('option',{value:s.id},s.name+' · '+s.host)));
    pick.value=id;
    const content=h('div',{},monitorBody(id));
    pick.onchange=()=>{
      content.replaceChildren(monitorBody(pick.value));
      if(!state.health[pick.value]) checkHealth(pick.value);
    };
    if(!state.health[id]) queueMicrotask(()=>checkHealth(id));
    return [h('div',{class:'page-title'},h('h3',{},'Мониторинг VPS'),h('button',{onclick:()=>close()},'Закрыть')),pick,content];
  });
}

async function checkHealth(id) {
  const started=generation();
  const target=state.servers.find(s=>s.id===id);
  if (!target) return;
  const activeCheck=checking.get(id);
  if(activeCheck){
    if(activeCheck.started!==started)activeCheck.retry=true;
    return;
  }
  const request={started,retry:false};
  checking.set(id,request);
  document.querySelectorAll('[data-monitor]').forEach(el=>{if(el.dataset.monitor===id) el.replaceWith(monitorBody(id));});
  let entry;
  try {
    const rep = await Health(id);
    entry = { ...rep, level:rep.problems.length?'fail':rep.warnings.length?'warn':rep.installed?'ok':'none' };
  } catch (e) {
    const m = msg(e);
    // Ключ сервера подтверждает только пользователь: фоновая проверка диалогов не показывает.
    entry = m.startsWith('UNKNOWN_HOST:')
      ? { level: 'unknown', problems: [], warnings: ['ключ сервера ещё не подтверждён: откройте сервер, чтобы его проверять'] }
      : { level: 'fail', warnings: [], problems: [m.startsWith('HOST_KEY_CHANGED:')
        ? 'ключ сервера изменился, подключение остановлено: откройте сервер, чтобы узнать подробности'
        : 'Не удалось подключиться по SSH. Проверьте сеть и данные входа в настройках сервера.'] };
  }
  const current=state.servers.find(s=>s.id===id);
  if (!current || current.host!==target.host || current.port!==target.port || current.fingerprint!==target.fingerprint) {
    checking.delete(id);
    if(current) return checkHealth(id);
    return;
  }
  if(started!==generation() || (!available() && entry.ms==null))
    entry={level:'unknown',problems:[],warnings:[navigator.onLine?'Сеть изменилась. Ожидается повторная проверка.':'Компьютер без сети. Состояние VPS неизвестно.']};
  recordSample(id,entry);
  try {
    await observeAlert(current,entry);
  }catch{
    state.alertError='Не удалось отправить уведомление. Проверьте разрешения системы.';
    const box=document.querySelector('.alert-feedback');
    if(box)box.textContent=state.alertError;
  }
  checking.delete(id);
  if(!state.servers.some(s=>s.id===id))return;
  state.health[id] = { ...entry, at: new Date() };
  updateHealthViews(id);
  if(request.retry&&available())return checkHealth(id);
}

let recheck=false;
async function checkAllHealth() {
  if (state.healthRunning) return;
  state.healthRunning = true;
  updateSide();
  try {
    const queue=[...state.servers];
    await Promise.all(Array.from({length:3},async()=>{
      while(queue.length) await checkHealth(queue.shift().id);
    }));
  } finally {
    state.healthRunning = false;
    updateSide();
    if(recheck){
      recheck=false;
      if(available())checkAllHealth();
    }
  }
}

function updateSide() {
  const side=document.querySelector('aside.side');
  if(side&&!side.querySelector('input:focus')){
    const replacement=renderSide();
    const top=side.scrollTop;
    side.replaceWith(replacement);
    replacement.scrollTop=top;
  }
  const bad = state.servers.filter((s) => state.health[s.id]?.level === 'fail').length;
  WindowSetTitle(bad && (enabled()||state.view==='admin') ? `Переправа — проблемы: ${bad}` : 'Переправа');
}

function updateHealthViews(id) {
  document.querySelectorAll('[data-monitor]').forEach(el=>{if(el.dataset.monitor===id) el.replaceWith(monitorBody(id));});
  updateSide();
  if(state.view==='admin')document.querySelector('.server-cards')?.replaceWith(serverCards());
  document.querySelectorAll(`[data-health="${id}"]`).forEach((el) => el.replaceWith(healthNotice(id)));
}

function healthNotice(id) {
  const hs = state.health[id];
  const box = h('div', { 'data-health': id },h('button',{class:'link-btn',onclick:()=>openMonitor(id)},'Мониторинг VPS'));
  if (!hs || hs.level === 'none') return box;
  if (hs.level === 'ok') {
    box.append(h('p', { class: 'hint pass', style: 'margin:0 0 10px' }, `Наблюдение: проблем нет, проверено в ${timeStr(hs.at)}.`));
    return box;
  }
  const again = h('button', { style: 'margin-top:8px' }, 'Проверить снова');
  again.addEventListener('click', () => { again.disabled = true; checkHealth(id); });
  box.append(h('div', { class: `notice${hs.level === 'fail' ? ' notice-bad' : ''}` },
    h('b', {}, hs.level === 'fail' ? 'Проблемы на сервере' : 'Стоит проверить'),
    h('ul', { class: 'health-list' }, [...hs.problems, ...hs.warnings].map((t) => h('li', {}, t))),
    h('small', {}, `Проверено в ${timeStr(hs.at)}. Приложение проверяет все серверы каждые 5 минут, пока оно открыто.`),
    h('div', {}, again)));
  return box;
}

const navPaths = {
  home:'M3 10 12 3 21 10V21H15V14H9V21H3Z',
  client:'M12 3V12M6 6A9 9 0 1 0 18 6',
  jobs:'M9 5H21M9 12H21M9 19H21M2 5L4 7 7 3M2 12H6M2 19H6',
  copies:'M3 11A9 9 0 1 1 5 18M3 4V11H10M12 7V12L16 15',
  mark:'M2 15H22M6 18V5M18 18V5M2 12Q5 10 6 6Q12 18 18 6Q20 11 22 12M3 20Q7 18 12 20T21 20',
};
function icon(kind){
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('viewBox','0 0 24 24');
  svg.setAttribute('aria-hidden','true');
  const path=document.createElementNS(svg.namespaceURI,'path');
  path.setAttribute('d',navPaths[kind]);svg.append(path);return svg;
}
function renderSide() {
  const running=[...operations.values()].flatMap(list=>[...list.values()]).filter(o=>o.running).length;
  const item=(view,label,symbol,onclick,badge)=>h('button',{class:'nav-item'+(state.view===view?' selected':''),onclick},
    icon(symbol),label,badge&&h('small',{},badge));
  if(['empty','history','client'].includes(state.view))return h('aside',{class:'side'},h('h1',{},icon('mark'),'Переправа'),
    h('nav',{'aria-label':'Главное меню'},item('empty','Главная','home',goHome),
      item('history','История','copies',showHistory),item('client','Подключение','client',openClient)),
    h('div',{class:'side-foot'},item('admin','Управление VPS','jobs',showAdmin,running?String(running):'')));
  const servers=h('div',{class:'server-list'});
  const search=h('input',{type:'search',placeholder:'Имя или адрес',value:state.query||'','aria-label':'Поиск сервера'});
  const populate=()=>{
    state.query=search.value;
    const matches=state.servers.filter(s=>(s.name+' '+s.host).toLowerCase().includes(search.value.trim().toLowerCase()));
    servers.replaceChildren(...matches.map(s=>{
      const level=state.health[s.id]?.level||'unknown';
      return h('button',{class:'server-item'+(viewing(s.id)?' active':''),title:HEALTH_TITLES[level],onclick:()=>openServer(s.id)},
        h('span',{class:'dot dot-'+level}),s.name,h('small',{},s.host));
    }));
    if(!matches.length&&search.value)servers.append(h('p',{class:'hint'},'Сервер не найден'));
  };
  search.oninput=populate; populate();
  return h('aside',{class:'side'},h('h1',{},icon('mark'),'Переправа'),
    h('nav',{'aria-label':'Главное меню'},
      item('empty','На главную','home',goHome),
      item('admin','Управление VPS','client',showAdmin),
      item('jobs','Операции','jobs',showJobs,running?String(running):''),
      item('copies','Копии','copies',()=>showCopies())),
    h('div',{class:'side-label'},'Серверы',h('button',{class:'link-btn',title:'Добавить сервер','aria-label':'Добавить сервер',onclick:()=>openForm(null)},'+')),
    state.servers.length>3&&search,servers,
    !state.servers.length&&h('button',{onclick:()=>openForm(null)},'Добавить сервер'),
    h('div',{class:'side-foot'},h('button',{class:'link-btn',disabled:state.healthRunning,onclick:checkAllHealth},
      state.healthRunning?'Идёт проверка…':'Проверить все серверы')));
}

function render(main) {
  root.replaceChildren(renderSide(), h('main',{class:'main'},main));
}
function serverCards(){
  return h('div',{class:'server-cards'},state.servers.map(s=>{
    const level=state.health[s.id]?.level||'unknown';
    return h('button',{class:'server-card',onclick:()=>openServer(s.id)},
      h('strong',{},s.name),h('small',{},s.host),
      h('span',{},h('span',{class:'dot dot-'+level}),HEALTH_TITLES[level],
        state.health[s.id]?.ms!=null && ' · '+latency(state.health[s.id].ms)));
  }));
}
function profilePanel(cs){
  const rows=h('div'),error=h('p',{class:'error',role:'status'});
  const panel=h('section',{class:'panel'},h('div',{class:'page-title'},h('h3',{},'Мои подключения'),
    cs.saved?.link&&h('button',{onclick:()=>change('save')},'Сохранить последнее…')),rows,error);
  async function change(action,name=''){
    let value='';
    if(action==='save'||action==='rename'){
      const input=h('input',{value:name,maxlength:48,'aria-label':'Имя профиля',placeholder:'Например, Дом'});
      value=await modal(close=>[h('h3',{},name?'Переименовать профиль':'Сохранить последнее подключение'),
        h('p',{},'Профиль сохранит ссылку, режим, настройки DNS и исключения.'),input,
        h('div',{class:'modal-actions'},h('button',{onclick:()=>close(null)},'Отмена'),h('button',{onclick:()=>close(input.value)},'Сохранить'))]);
      if(value===null)return;
    }
    if(action==='delete'&&!await confirmDialog('Удалить «'+name+'»?','Удалится только запись из списка. Последнее подключение и доступ на сервере сохранятся.','Удалить'))return;
    if(action==='connect'&&cs.running&&!await confirmDialog('Переключиться на «'+name+'»?','Соединение прервётся, возможен прямой трафик. Если новый сервер не пройдёт проверку HTTPS, клиент вернёт прежний профиль.','Переключиться'))return;
    if(action==='connect'){
      state.profileError='';
      state.profileProgress=cs.running?'Проверяем «'+name+'» через HTTPS…':'Подключаем «'+name+'»…';
      error.className='hint';
      error.textContent=state.profileProgress;
    }
    panel.inert=true;
    try{
      await ClientProfile(action,name,value);
    }catch(e){
      if(action!=='connect'){error.textContent=msg(e);return}
      state.profileError=msg(e);
    }finally{
      panel.inert=false;
      if(action==='connect'){
        await refreshClient();
        state.profileProgress='';
        if(state.view==='empty')renderEmpty();
      }
    }
    if(action!=='connect'&&state.view==='empty')renderEmpty();
  }
  ClientProfiles().then(list=>{
    if(!list?.length){rows.append(h('p',{class:'hint'},'Подключитесь по ссылке или подписке и сохраните подключение под удобным именем.'));return;}
    if(cs.killSwitch)rows.append(h('p',{class:'hint'},'Для смены профиля сначала отключите VPN и снимите блокировку.'));
    for(const p of list){
      const star=p.favorite?'Убрать из избранного':'В избранное';
      rows.append(h('div',{class:'row',style:'margin:10px 0;flex-wrap:wrap'},
        h('button',{title:star,'aria-label':star+' · '+p.name,onclick:()=>change('favorite',p.name)},p.favorite?'★':'☆'),
        h('div',{style:'flex:1;min-width:120px;overflow-wrap:anywhere'},h('strong',{},p.name),h('div',{class:'hint'},p.mode)),
        h('button',{onclick:()=>change('connect',p.name),disabled:cs.killSwitch||cs.health==='retry'},cs.running?'Переключиться':'Подключить'),
        h('button',{'aria-label':'Действия · '+p.name,title:'Действия с профилем',onclick:async()=>{
          const action=await modal(close=>[h('h3',{},p.name),h('p',{class:'hint'},p.mode),
            h('div',{class:'modal-actions'},h('button',{onclick:()=>close(null)},'Закрыть'),
              h('button',{onclick:()=>close('rename')},'Переименовать'),
              h('button',{class:'danger',onclick:()=>close('delete')},'Удалить'))]);
          if(action)await change(action,p.name);
        }},'•••')));
    }
  }).catch(e=>{error.textContent=msg(e)});
  return panel;
}

function showHistory() {
  state.view='history';state.selected=null;
  const rows=h('div',{class:'panel timeline'});
  const labels={start:'Подключено',end:'Отключено',interrupted:'Предыдущий сеанс прерван · обнаружено при запуске',
    offline:'Нет ответа по HTTPS',crash:'Сбой ядра',retry:'Переподключение',recovered:'Связь восстановлена',restarted:'Ядро перезапущено',failed:'Не удалось подключиться'};
  const clear=h('button',{onclick:async()=>{
    if(await confirmDialog('Очистить историю?','Записи на этом компьютере будут удалены. Подключение сохранится.','Очистить')) load(true);
  }},'Очистить историю');
  async function load(remove=false){
    try{
      const data=await SessionHistory(remove);
      const events=data.events||[];
      clear.disabled=!events.length&&!data.unavailable;
      rows.replaceChildren();
      if(data.unavailable)rows.append(h('p',{class:'error'},'Не удалось прочитать или сохранить историю.'));
      if(!events.length&&!data.unavailable)rows.append(h('p',{class:'hint'},'Подключений пока нет.'));
      for(const row of events.reverse()){
        const seconds=Math.max(0,Math.floor((row.at-row.start)/1000));
        const duration=row.kind==='end'?' · '+Math.floor(seconds/60)+' мин '+seconds%60+' с':'';
        const level=['start','recovered','restarted'].includes(row.kind)?'ok':row.kind==='end'?'none':'warn';
        rows.append(h('div',{class:'point-row'},h('div',{},h('b',{},h('span',{class:'dot dot-'+level}),labels[row.kind]+duration),
          h('small',{},row.name)),h('time',{},new Date(row.at).toLocaleString('ru-RU'))));
      }
    }catch{rows.textContent='Не удалось открыть историю.'}
  }
  render([h('div',{class:'page-title'},h('h2',{},'История подключений'),clear),
    h('p',{class:'subtitle'},'Последние 100 событий на этом устройстве. Сайты и ссылки не записываются.'),rows]);
  load();
}

function showAdmin(){
  state.view='admin';state.selected=null;
  const feedback=h('p',{role:'status',class:'hint alert-feedback'},state.alertError||'');
  const toggle=h('input',{type:'checkbox',checked:enabled(),onchange:async()=>{
    toggle.disabled=true;
    try{
      await configureAlerts(toggle.checked,state.servers);
      state.alertError='';feedback.textContent=toggle.checked?'Уведомления включены.':'Уведомления отключены.';
    }catch(e){toggle.checked=enabled();feedback.textContent=msg(e)}
    finally{toggle.disabled=false}
  }});
  render([h('h2',{},'Управление VPS'),
    h('div',{class:'page-title'},h('h3',{},'Серверы · '+state.servers.length),
      !!state.servers.length&&h('button',{class:'link-btn',onclick:()=>openMonitor(state.servers.find(s=>state.health[s.id]?.level==='fail')?.id||state.servers[0].id)},'Мониторинг'),
      h('button',{onclick:()=>openForm(null)},'+ Добавить сервер')),
    serverCards(),
    h('section',{class:'panel alert-settings'},h('label',{},toggle,h('span',{},'Уведомлять о сбоях VPS и восстановлении')),
      h('p',{class:'hint'},'После двух проверок с одной проблемой. Проверяем каждые 5 минут, пока приложение запущено.'),
      feedback)]);
}

function renderEmpty(){
  const cs=state.client||{};
  const saved=cs.saved;
  const pending=cs.health==='retry';
  const quick=!cs.running&&!cs.killSwitch&&!pending&&saved?.link;
  const problem=h('div',{role:'status'});
  if(!state.profileProgress&&(state.profileError||cs.error||cs.notice))
    problem.append(h('p',{class:cs.error?'error':'notice'},state.profileError||cs.error||cs.notice));
  state.profileError='';
  const resume=async e=>{
    if(saved.tun && cs.os==='windows' && cs.tunReady===false){
      await openClient('', true);
      return;
    }
    const btn=e.currentTarget;
    btn.disabled=true;btn.textContent='Подключаюсь…';
    try{
      await ClientConnect({...saved});
      await refreshClient();
      if(state.view==='empty')renderEmpty();
    }catch(err){
      if(state.view==='empty') await openClient(msg(err));
    }
  };
  const stop=async e=>{
    e.currentTarget.disabled=true;
    try{ await ClientDisconnect();await refreshClient();if(state.view==='empty')renderEmpty(); }
    catch(err){problem.textContent=msg(err);if(state.view==='empty')document.querySelector('.connection-summary button').disabled=false}
  };
  const active=cs.running||cs.killSwitch||pending;
  const mode=cs.tun?'Весь трафик':cs.systemProxy?'Системный прокси':'Локальный прокси';
  render([h('h2',{},'Переправа'),
    h('div',{class:'connection-summary'},icon('mark'),h('div',{},
      h('span',{class:'family-label'},'МОЁ ПОДКЛЮЧЕНИЕ'),
      h('strong',{},pending?'Переподключение':cs.running&&cs.health==='offline'?'Нет ответа по HTTPS':cs.killSwitch?(cs.running?'TUN · Kill Switch включён':'Kill Switch · сеть заблокирована'):cs.running?'Подключено':'Нет подключения'),
      h('small',{},cs.running?[(cs.name||'Профиль VPN'),mode].join(' · '):cs.killSwitch||pending?'Ожидание перезапуска ядра':quick?
        [(state.servers.find(s=>s.id===saved.serverId)?.name|| (saved.link.startsWith('https://')?'Подписка':'Последний профиль')),saved.killSwitch?'TUN + Kill Switch':saved.tun?'TUN':saved.systemProxy?'Системный прокси':'Локальный прокси'].join(' · '):'VPN на этом компьютере выключен')),
      h('button',{class:'primary',onclick:active?stop:quick?resume:openClient},active?(cs.killSwitch?'Отключить VPN и снять блокировку':'Отключиться'):quick?'Быстрое подключение':'Подключиться')),
    problem,state.profileProgress?h('p',{role:'status'},state.profileProgress):profilePanel(cs)]);
}

function showJobs(){
  state.view='jobs';state.selected=null;
  const rows=state.servers.filter(s=>operations.get(s.id)?.size).map(s=>
    h('section',{class:'panel'},h('button',{class:'link-btn',onclick:()=>openServer(s.id)},s.name),operationRow(s.id)));
  render([h('h2',{},'Операции'),h('p',{class:'subtitle'},'Последний результат каждого действия в этом сеансе'),
    ...(rows.length?rows:[h('div',{class:'panel'},'Операций пока нет.')])]);
}

function showCopies(id){
  state.view='copies'; state.selected=null;
  const server=state.servers.find(s=>s.id===id)||state.servers[0];
  const picker=h('select',{'aria-label':'Сервер для восстановления',onchange:e=>showCopies(e.target.value)},
    state.servers.map(s=>h('option',{value:s.id},s.name+' · '+s.host)));
  if(server)picker.value=server.id;
  render([h('h2',{},'Копии'),h('p',{class:'subtitle'},'Зашифрованные точки восстановления на этом компьютере'),
    ...(server?[picker,operationRow(server.id),pointPanel(server)]:[h('p',{},'Нет сохранённых серверов.')])]);
}

function pointPanel(server){
  const id=server.id, rows=h('div',{},'Загружаем копии…');
  const errors=h('div',{role:'status'});
  const panel=h('section',{class:'panel points'},h('div',{class:'page-title'},
    h('h3',{},'Точки восстановления'),h('button',{onclick:()=>perform('Создание копии',()=>CreatePoint(id))},'Создать копию')),
    h('p',{class:'hint'},'Перед очисткой, сменой роли и заменой настройки приложение сохраняет проверенную копию. Доступна только для этого VPS и учётной записи ПК.'),
    errors,rows);
  const reasons={manual:'Вручную',role:'Перед сменой роли',cleanup:'Перед очисткой',restore:'Перед восстановлением'};
  async function perform(label,fn,restore=false){
    const finish=beginOperation(id,'maintenance',label);
    if(!finish)return;
    panel.inert=true; errors.replaceChildren();
    try{
      await withHost(id,fn);
      finish();
      if(restore&&viewing(id))openServer(id);
    }catch(e){finish(e);errors.replaceChildren(h('p',{class:'error'},msg(e)));}
    finally{panel.inert=false;await load();}
  }
  async function load(){
    try{
      const data=await RecoveryPoints(id)||[];
      rows.replaceChildren(...data.map(p=>{
        if(!p.key)return h('p',{class:'error'},'Повреждённая или недоступная копия');
        const date=new Date(p.time).toLocaleString('ru-RU');
        const role=MODE_NAMES[p.role]+(p.opened?' с клиентами':'');
        const restore=async()=>{
          const ok=await confirmDialog('Восстановить «'+server.name+'»?',
            server.host+' · '+date+' · '+role+'. Текущая установка будет сохранена и заменена. Соединения прервутся, а прежние ключи и доступы снова станут действующими.'+
            (p.hasPP?' Для PP1 потребуется повторное получение сертификата. Подтверждая, вы принимаете условия Let’s Encrypt.':''),'Восстановить');
          if(ok)perform('Восстановление VPS',()=>RestorePoint(id,p.key),true);
        };
        return h('div',{class:'point-row'},h('div',{},h('b',{},date+' · '+role),
          h('small',{},reasons[p.reason]+' · Порт '+p.port+(p.hasPP?' · PP1':''))),h('button',{onclick:restore},'Восстановить…'));
      }));
      if(!data.length)rows.textContent='Для этого VPS ещё нет копий.';
    }catch(e){rows.replaceChildren(h('p',{class:'error'},msg(e)));}
  }
  load();return panel;
}

function openForm(server) {
  state.view = 'form';
  state.editing = server;
  const f = {
    name: h('input', { value: server?.name || '' }),
    host: h('input', { value: server?.host || '' }),
    clientHost: h('input', { value: server?.clientHost || '', placeholder: 'По умолчанию — адрес SSH' }),
    port: h('input', { type: 'number', min: 1, max: 65535, value: server?.port || 22 }),
    user: h('input', { value: server?.user || 'root' }),
    auth: h('select', {},
      h('option', { value: 'password' }, 'Пароль'),
      h('option', { value: 'key' }, 'SSH-ключ')),
    password: h('input', { type: 'password', autocomplete: 'off' }),
    keyPath: h('input', { value: server?.keyPath || '' }),
    passphrase: h('input', { type: 'password', autocomplete: 'off' }),
    sudo: h('input', { type: 'password', autocomplete: 'off' }),
  };
  f.auth.value = server?.authType || 'password';
  const pwBox = h('label', { class: 'field' },
    h('span', {}, server?.hasPassword ? 'Пароль (оставьте пустым, чтобы не менять)' : 'Пароль'), f.password);
  const keyBox = h('div', {},
    h('label', { class: 'field' }, h('span', {}, 'Путь к файлу ключа'), f.keyPath),
    h('label', { class: 'field' }, h('span', {}, 'Пароль ключа, если есть'), f.passphrase));
  const syncAuth = () => {
    pwBox.hidden = f.auth.value !== 'password';
    keyBox.hidden = f.auth.value !== 'key';
  };
  f.auth.addEventListener('change', syncAuth);
  syncAuth();
  const errorBox = h('div');

  const save = async () => {
    errorBox.replaceChildren();
    try {
      const saved = await SaveServer({
        id: server?.id || '', name: f.name.value.trim(), host: f.host.value, port: Number(f.port.value),
        clientHost: f.clientHost.value.trim(),
        user: f.user.value, authType: f.auth.value, keyPath: f.keyPath.value, password: f.password.value,
        passphrase: f.passphrase.value, sudoPassword: f.sudo.value,
      });
      await refreshServers();
      if(server && (server.host!==saved.host || server.port!==saved.port)) forgetSamples(saved.id);
      else delete state.health[saved.id];
      openServer(saved.id, !!server && (server.clientHost || server.host) !== (saved.clientHost || saved.host));
    } catch (e) {
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
    }
  };

  render([
    h('h2', {}, server ? 'Настройки сервера' : 'Новый сервер'),
    h('p', { class: 'subtitle' }, 'Данные хранятся только на этом компьютере, пароли зашифрованы ключом вашей учётной записи Windows.'),
    h('div', { class: 'panel form' }, errorBox,
      h('label', { class: 'field' }, h('span', {}, 'Название'), f.name),
      h('div', { class: 'grid2' },
        h('label', { class: 'field' }, h('span', {}, 'Адрес SSH'), f.host),
        h('label', { class: 'field' }, h('span', {}, 'Порт SSH'), f.port)),
      h('label', { class: 'field' }, h('span', {}, 'Адрес для клиентских ссылок (необязательно)'), f.clientHost,
        h('p', {class: 'hint'}, 'IPv4 или домен, доступный клиентам. Используется для ссылок пользователей, не меняет SSH или сетевую конфигурацию сервера.')),
      h('label', { class: 'field' }, h('span', {}, 'Пользователь'), f.user),
      h('label', { class: 'field' }, h('span', {}, 'Способ входа'), f.auth),
      pwBox, keyBox,
      h('label', { class: 'field' }, h('span', {}, 'Пароль sudo, если вход не под root'), f.sudo,
        h('p', { class: 'hint' }, 'Если пусто, используется пароль входа или sudo без пароля.')),
      h('div', { class: 'row' },
        h('button', { class: 'primary', onclick: save }, 'Сохранить'),
        h('button', { onclick: () => (server ? openServer(server.id) : goHome()) }, 'Отмена'))),
  ]);
}

function goHome() {
  state.view = 'empty';
  state.selected = null;
  renderEmpty();
}

const operations = new Map();
function operationRow(id) {
  const box = h('div', { role:'status', 'aria-live':'polite' });
  const list = operations.get(id) || new Map();
  operations.set(id, list);
  list.box = box;
  paintOperations(list);
  return box;
}
function paintOperations(list) {
  list.box.replaceChildren(...Array.from(list, ([key, op]) =>
    h('div', { class: op.error ? 'error' : 'notice' },
      op.running ? h('progress', { style:'width:60px;margin-right:8px' }) : '',
      op.time + ' · ' + op.label + (op.running ? '' : op.error ? ' · Ошибка. ' + op.error : ' · Готово'),
      !op.running && h('button', { style:'margin-left:10px', onclick:()=>{
        list.delete(key); if(state.view==='jobs')showJobs();else paintOperations(list);
      } }, 'Скрыть'))));
}
function beginOperation(id, key, label) {
  const list = operations.get(id);
  if (list.get(key)?.running) return null;
  const op = { label, running:true, time:new Date().toLocaleTimeString() };
  list.set(key, op);
  paintOperations(list);
  updateSide();
  return (error, note) => {
    op.running = false;
    if (note) op.label = note;
    op.error = error ? msg(error) : '';
    paintOperations(list);
    updateSide();
  };
}
const viewing = id => state.selected === id && state.view === 'server';
async function openServer(id, updateHost = false) {
  state.view = 'server';
  state.selected = id;
  const server = state.servers.find((s) => s.id === id);
  const body = h('div', {}, h('p', { class: 'subtitle' }, 'Подключаюсь к серверу...'));
  render([
    h('div', { class: 'row', style: 'justify-content: space-between' },
      h('h2', { style: 'margin:0;font-size:20px' }, server.name),
      h('div',{class:'row'},h('button', { onclick: () => openServer(id) }, 'Обновить'),
        h('button',{onclick:()=>openForm(server)},'Изменить SSH'),
        h('button',{class:'danger',onclick:()=>removeServer(server)},'Убрать из списка'))),
    h('p', { class: 'subtitle' }, `${server.user ? server.user+'@' : ''}${server.host}:${server.port||22}`),
    operationRow(id),
    body,
  ]);
  try {
    const st = await withHost(id, () => Status(id));
    if (!body.isConnected || !viewing(id)) return;
    renderServerBody(body, server, st, updateHost);
  } catch (e) {
    if (state.selected !== id || state.view !== 'server') return;
    body.replaceChildren(h('div', { class: 'error' }, msg(e)));
  }
}

async function removeServer(server) {
  const ok = await confirmDialog('Убрать сервер из списка?',
    `«${server.name}» и сохранённые пароли будут удалены из приложения. Автокопии привязаны к этой карточке и станут недоступны. На самом сервере ничего не изменится.`, 'Убрать');
  if (!ok) return;
  await DeleteServer(server.id);
  forgetSamples(server.id);
  await refreshServers();
  showAdmin();
}

// Результат exitctl reach: связь между двумя серверами из списка.
function reachNotice(rep, fromName, toName) {
  if (rep.ok) return h('p', { class: 'hint pass' }, `${fromName} достаёт до ${toName}: связь есть.`);
  return h('div', { class: 'notice' }, `${fromName} не достаёт до ${toName}: ${rep.message}.`);
}

const MODE_NAMES = { simple: 'простой режим', bridge: 'мост', exit: 'выход' };

const stat = (label, value) => h('div', { class: 'stat' }, h('small', {}, label), h('b', {}, value));
// SNI сервера: при плавной смене их два — актуальный и прежний, показываем оба.
const sniText = (st) => (st.server_names && st.server_names.length ? st.server_names : [st.sni]).join(', ');

function statusPanel(st) {
  const mem = st.memory;
  return h('div', { class: 'panel' }, h('h3', {}, 'Сервер'),
    h('div', { class: 'stats' },
      h('div', { class: 'stat' }, h('small', {}, 'Xray'),
        st.xray.active ? h('b', { class: 'pass' }, 'работает')
          : st.xray.version ? h('b', { class: 'fail' }, 'не работает') : h('b', {}, 'не установлен')),
      st.installed && stat('Режим', st.bridge_user ? 'выход и для клиентов' : MODE_NAMES[st.mode]),
      !st.installed && stat('Годится как', Object.keys(MODE_NAMES)
        .filter((m) => st.capabilities?.[m]).map((m) => MODE_NAMES[m]).join(', ') || 'ничего из вариантов'),
      st.installed && stat('SNI', sniText(st)),
      stat('Внешний IP', st.public_ip || '—'),
      stat('Система', st.os || '—'),
      stat('Работает', formatUptime(st.uptime_seconds)),
      stat('Нагрузка', st.load?.length ? `${st.load[0]} (ядер: ${st.cpu_count})` : '—'),
      stat('Память', mem ? `свободно ${formatBytes(mem.available)} из ${formatBytes(mem.total)}` : '—'),
      stat('Диск', `свободно ${formatBytes(st.disk.free)} из ${formatBytes(st.disk.total)}`)));
}

// Ограниченный исходящий трафик определяет, для чего сервер вообще годится.
function egressWarning(st) {
  const blocked = Object.entries(st.egress || {}).filter(([, ok]) => !ok).map(([host]) => host);
  if (!blocked.length || st.capabilities?.simple) return null;
  const tail = st.capabilities?.bridge
    ? 'Выходом или простым режимом он быть не может. Мостом — может, если достанет до выхода: это приложение проверит при добавлении выхода.'
    : 'Ни одна из ролей ему не подходит.';
  return h('div', { class: 'notice' },
    `У этого сервера ограничен исходящий трафик: нет связи с ${blocked.join(', ')}. ${tail}`);
}

function interfacePlanPanel(server, network, allowTrial, refreshBinding) {
  const addresses = (network.interfaces || []).flatMap(i => (i.addresses || []).filter(a => a.family === 'inet' && a.scope === 'global').map(a => ({name: i.name, address: a.address})));
  if (new Set(addresses.map(a => a.name)).size < 2) return h('p', {class: 'hint'}, 'Для разделения интерфейсов нужны два интерфейса с IPv4-адресами.');
  const makeSelect = () => h('select', {}, addresses.map(a => h('option', {value: a.address}, `${a.name} · ${a.address}`)));
  const incoming = makeSelect(), outgoing = makeSelect();
  outgoing.value = addresses.find(a => a.name !== addresses[0].name).address;
  const result = h('div'), btn = h('button', {}, 'Проверить выбор');
  const clear = () => result.replaceChildren();
  incoming.addEventListener('change', clear); outgoing.addEventListener('change', clear);
  btn.addEventListener('click', async () => {
    btn.disabled = incoming.disabled = outgoing.disabled = true;
    result.replaceChildren(h('p', {class:'hint'}, 'Проверяю актуальные адреса VPS...'));
    try {
      const p = await InterfacePlan(server.id, incoming.value, outgoing.value);
      result.replaceChildren(h('p', {}, `Вход: ${p.incoming.interface} (${p.incoming.address}), выход: ${p.outgoing.interface} (${p.outgoing.address})`),
        h('p', {class:'hint'}, `Состояние: ${p.incoming.state || '—'} / ${p.outgoing.state || '—'}.`),
        h('p', {class:'hint'}, p.routes_known ? `Маршрутов IPv4 по умолчанию на выходе: ${p.routes.length}. Это не доказательство доступности или фактического маршрута.` : 'Маршруты недоступны.'),
        h('p', {class: p.route_status === 'mismatch' ? 'error' : 'notice'}, p.route_status === 'match' ? 'Маршруты для контрольных адресов соответствуют выбранному выходу.' : p.route_status === 'mismatch' ? 'Маршрутизация не соответствует выбранному выходу.' : 'Не удалось подтвердить маршрутизацию.'),
        ...(p.route_checks || []).map(c => stat(c.destination, `${c.interface || '—'} · ${c.gateway || 'без шлюза'} · ${c.status === 'match' ? 'совпадает' : c.status === 'mismatch' ? 'другой интерфейс' : 'неизвестно'}`)),
        h('p', {class:'hint'}, 'Проверка таблицы ядра без отправки пакетов. Не проверяет доступность сети, обратный путь и DNS.'),
        h('pre', {class:'log'}, JSON.stringify(p.preview, null, 2)),
        h('p', {class:'notice'}, 'Выбор проверен, изменения не применены.'));
      if (allowTrial && p.route_status === 'match' && p.incoming.state === 'UP' && p.outgoing.state === 'UP') {
        const applyBtn = h('button', {class:'primary'}, 'Пробное применение (120 с)');
        applyBtn.addEventListener('click', async () => {
          if (!await confirmDialog('Экспериментальный Dual Interface', 'Xray будет перезапущен. Если клиентская связь потеряется, не подтверждайте настройку: запланирован откат через 120 секунд. Таймер ещё не испытан на Linux; используйте только тестовый VPS с независимым SSH-доступом.', 'Пробовать')) return;
          if (state.selected !== server.id || state.view !== 'server') return;
          applyBtn.disabled = btn.disabled = incoming.disabled = outgoing.disabled = true;
          let error = null;
          try { await InterfaceTrial(server.id, p.incoming.address, p.outgoing.address); }
          catch (e) { error = e; }
          finally { await refreshBinding(error); }
        });
        result.append(applyBtn);
      }
    } catch (e) { result.replaceChildren(h('div', {class:'error'}, msg(e))); }
    finally { btn.disabled = incoming.disabled = outgoing.disabled = false; }
  });
  return h('div', {}, h('h4', {}, 'Dual Interface — предварительная проверка'), h('label', {class:'field'}, h('span', {}, 'Вход'), incoming), h('label', {class:'field'}, h('span', {}, 'Выход'), outgoing), btn, result);
}

function networkPanel(network, server, binding, st) {
  if (!network) return null;
  const actions = h('div');
  const plan = h('div');
  const compatible = st.mode === 'simple' && !st.bridge_user && !!st.tool_sha256 && st.tool_sha256 === st.bundled_tool_sha256;
  const refreshBinding = async (error = null) => {
    try { binding = await InterfaceState(server.id); renderActions(); }
    catch (e) { actions.append(h('p', {class:'error'}, msg(e))); }
    if (error) actions.append(h('p', {class:'error'}, msg(error)));
  };
  function renderActions() {
    actions.replaceChildren();
    if (binding && binding.state !== 'unconfigured') actions.append(h('div', {class: binding.state === 'conflict' ? 'error' : 'notice'},
      h('b', {}, binding.state === 'configured' ? 'Привязка сохранена в Xray' : binding.state === 'pending' ? 'Пробная привязка — ожидается подтверждение' : binding.state === 'conflict' ? 'Несогласованная привязка — требуется проверка' : 'Внешняя привязка Xray'),
      binding.state === 'pending' && binding.deadline ? h('p', {class:'hint'}, `Срок подтверждения: ${new Date(binding.deadline * 1000).toLocaleString('ru-RU')}.`) : null,
      h('p', {}, `Вход: ${binding.incoming || '—'} · выход: ${binding.outgoing || '—'}`),
      binding.incoming && binding.incoming !== (server.clientHost || server.host) ? h('p', {class:'hint'}, 'Адрес входа отличается от адреса клиентских ссылок. Проверьте соответствие домена или NAT.') : null));
    if (binding?.state === 'pending') {
      actions.append(h('p', {class:'notice'}, `Пробная привязка ${binding.incoming} → ${binding.outgoing}. Подтвердите только после проверки нового клиентского подключения.`));
      const keep = h('button', {class:'primary'}, 'Связь проверена — сохранить');
      const token = binding.token;
      keep.addEventListener('click', async () => {
        if (!await confirmDialog('Сохранить привязку?', 'Подтверждение отключает автоматический откат. Убедитесь, что клиент действительно подключается через выбранный вход и трафик проходит.', 'Сохранить')) return;
        keep.disabled = true;
        try { await InterfaceConfirm(server.id, token); await refreshBinding(); }
        catch (e) { await refreshBinding(e); }
      });
      actions.append(keep);
    }
    if (binding?.state === 'configured' || binding?.state === 'pending') {
      const reset = h('button', {class:'danger'}, 'Снять привязку');
      reset.addEventListener('click', async () => {
        if (!await confirmDialog('Снять привязку?', 'Xray будет перезапущен. Системные маршруты не меняются.', 'Снять')) return;
        reset.disabled = true;
        try { await InterfaceReset(server.id); await refreshBinding(); }
        catch (e) { await refreshBinding(e); }
      });
      actions.append(reset);
    }
    if (binding) actions.append(h('button', {onclick:() => refreshBinding()}, 'Обновить состояние привязки'));
    if (!compatible && binding?.state === 'unconfigured') actions.append(h('p', {class:'hint'}, 'Пробное применение доступно только для простого сервера с актуальным exitctl.'));
    plan.replaceChildren(interfacePlanPanel(server, network, compatible && binding?.state === 'unconfigured', refreshBinding));
  }
  renderActions();
  return h('div', {class: 'panel'}, h('h3', {}, 'Сетевые интерфейсы VPS'),
    h('p', {class: 'hint'}, 'Диагностика не меняет маршруты. Пробная привязка Xray — экспериментальная функция.'),
    ...(network.interfaces || []).map(i => stat(i.name, `${i.state || '—'} · ${(i.addresses || []).map(a => `${a.address}/${a.prefix}`).join(', ') || 'нет адресов'}`)),
    h('h4', {}, 'Маршруты по умолчанию'),
    network.default_routes === null ? h('p', {class: 'hint'}, 'Не удалось получить все маршруты.') :
      (network.default_routes || []).length ? network.default_routes.map(r => stat(`${r.family} · ${r.interface || '—'}`, `${r.gateway || 'без шлюза'} · таблица ${r.table}${r.metric == null ? '' : ` · метрика ${r.metric}`}`)) : h('p', {class: 'hint'}, 'Не найдены'),
    h('h4', {}, 'Правила маршрутизации'),
    network.policy_rules == null ? h('p', {class: 'hint'}, 'Правила недоступны.') :
      network.policy_rules.map(r => stat(`${r.family} · ${r.priority ?? '—'}`, `из ${r.src || 'all'} в ${r.dst || 'all'} · ${r.table ?? r.action ?? '—'}${r.iif ? ` · вход ${r.iif}` : ''}${r.oif ? ` · выход ${r.oif}` : ''}${r.fwmark ? ` · метка ${r.fwmark}` : ''}`)), actions, plan);
}

function subscriptionsPanel(server, st, updateHost) {
  const panel = h('section', { class: 'panel pp-panel' });
  const title = h('h3', {}, 'Подписки');
  const content = h('div');
  const message = h('div', { role:'status', 'aria-live':'polite' });
  panel.append(title, content, message);
  let current = null, busy = false;
  const call = (action, user = '') => SubscriptionPanel(server.id, action, user);
  const known = (name) => Object.hasOwn(current?.users || {}, name);
  const caption = name => name === '@exit' ? 'Выходная нода' : name;
  const refresh = async (action = 'status') => {
    current = await call(action);
    draw();
    if (action === 'sync' && current.installed) {
      const total = current.total ?? Object.keys(current.users).length;
      const failed = current.failed?.length || 0;
      if (!total) return 'Нет подписок для обновления.';
      const summary = 'Обновлено подписок — ' + (total - failed) + ' из ' + total + '.';
      if (failed) throw new Error(summary + ' Не удалось обновить — ' + current.failed.map(caption).join(', '));
      return summary;
    }
  };
  async function run(text, task, passive = false) {
    if (busy) return;
    const finish = passive ? () => {} : beginOperation(server.id, 'subscriptions', text);
    if (!finish) return;
    busy = true;
    content.inert = true;
    message.replaceChildren(h('p', {class:'hint'}, text));
    try {
      const result = await task();
      finish();
      if (!passive && !panel.isConnected && viewing(server.id)) openServer(server.id);
      message.replaceChildren(result ? h('p', {class:'hint'},result) : '');
    } catch (e) {
      finish(e);
      message.replaceChildren(h('div',{class:'error'},msg(e)),
        h('button',{onclick:()=>run('Проверка…',()=>refresh())},'Проверить состояние'));
    } finally { busy = false; content.inert = false; }
  }

  function setup() {
    const ipv4 = value => /^\d{1,3}(\.\d{1,3}){3}$/.test(value) &&
      value.split('.').every(part=>Number(part)<=255 && String(Number(part))===part);
    const suggested = [st.public_ip,server.host,server.clientHost].find(ipv4) || '';
    const address = h('input',{value:suggested, placeholder:'Публичный IPv4',inputmode:'decimal',autocomplete:'off'});
    const domain = h('input', {placeholder:'profiles.example.org', autocomplete:'off',spellcheck:'false'});
    const ipMode = h('input',{type:'radio',name:'pp-mode',checked:true,style:'width:auto'});
    const dnsMode = h('input',{type:'radio',name:'pp-mode',style:'width:auto'});
    const ipField = h('label',{},'Публичный IPv4 сервера',address);
    const dnsField = h('label',{},'Домен HTTPS',domain);
    const hint = h('p',{class:'hint'});
    const setMode = () => {
      ipField.hidden = !ipMode.checked;
      dnsField.hidden = ipMode.checked;
      hint.textContent = ipMode.checked
        ? 'Проверьте адрес входа на VPS. Сертификат на IP действует около 6 дней. Продление автоматическое. При смене IP потребуется новая ссылка.'
        : 'Укажите домен с DNS-записью на этот VPS. При смене IP можно сохранить адрес подписки.';
      message.replaceChildren();
    };
    ipMode.onchange = dnsMode.onchange = setMode;
    setMode();
    const port = h('input', {type:'number',min:1024,max:65535,value:8443});
    const ufw = h('input',{type:'checkbox',checked:true,style:'width:auto'});
    const install = h('button', {class:'primary'}, 'Установить и настроить HTTPS');
    install.onclick = async () => {
      const host = (ipMode.checked ? address : domain).value.trim(), number = Number(port.value);
      if (!host || ipv4(host)!==ipMode.checked || !port.checkValidity() || !number) {
        message.textContent = 'Укажите ' + (ipMode.checked?'публичный IPv4':'домен') + ' и порт HTTPS от 1024 до 65535.';
        return;
      }
      if (!await confirmDialog('Установить сервис подписок?',
        'На ' + server.name + ' будут установлены издатель, службы systemd и Certbot. Вы соглашаетесь с условиями Let’s Encrypt для выпуска сертификата на ' + host + '. ' +
        (ufw.checked ? 'В активном UFW разрешим TCP ' + number + ' и временно TCP 80 для проверки адреса.' : 'Правила UFW останутся прежними.'), 'Установить')) return;
      await run('Загружаем издатель и проверяем HTTPS. Установка может занять несколько минут…',async()=>{
        await InstallSubscriptions(server.id,host,number,ufw.checked);
        await refresh();
        return 'Сервис установлен. Теперь можно выпускать подписки.';
      });
    };
    return h('div',{},
      h('div',{class:'row'},h('label',{},ipMode,' По IP без домена'),h('label',{},dnsMode,' По домену')),
      hint,
      h('div',{class:'pp-setup'},
        ipField,dnsField,h('label',{},'Порт',port)),
      h('p',{class:'hint'},'Для выпуска и продления нужен свободный TCP 80, для подписок — отдельный порт. Разрешите оба порта в панели хостинга.'),
      h('label',{class:'pp-check'},ufw,' Настроить активный UFW автоматически'),
      install);
  }

  async function manage(name, disabled=false) {
    const section = panel.closest('details');
    if (section) section.open = true;
    panel.scrollIntoView({block:'nearest'});
    if (busy) return;
    if (!current?.installed) {
      message.textContent = 'Сначала установите сервис подписок на этом сервере.';
      content.querySelector('input')?.focus();
      return;
    }
    const exists = known(name);
    const action = await modal(close => [
      h('h3',{},'Подписка · ' + caption(name)),
      h('p',{},exists ? 'Постоянная ссылка уже выпущена.' : 'Клиенты будут получать обновления по одной ссылке.'),
      name==='@exit' && h('p',{class:'fail'},'Служебный доступ моста. Передавайте только администратору.'),
      h('p',{class:'hint'},'Отзыв и перевыпуск прекращают обновление старой ссылки. Чтобы закрыть доступ по уже полученному профилю, отключите пользователя или смените UUID.'),
      h('div',{class:'modal-actions pp-actions'},
        h('button',{onclick:()=>close(null)},'Закрыть'),
        exists && h('button',{class:'danger',onclick:()=>close('revoke')},'Отозвать'),
        exists && !disabled && h('button',{onclick:()=>close('reissue')},'Перевыпустить'),
        !disabled && h('button',{class:'primary',onclick:()=>close(exists?'show':'issue')},exists?'Ссылка и QR':'Выпустить подписку'))
    ]);
    if (!action) return;
    if (['revoke','reissue'].includes(action) && !await confirmDialog(
        action==='revoke'?'Отозвать подписку?':'Заменить ссылку и ключ?',
        'Старая ссылка для «' + caption(name) + '» перестанет получать обновления. Сохранённые реквизиты VPN останутся действительными.',
        action==='revoke'?'Отозвать':'Перевыпустить')) return;
    await run('Обновляем подписку…', async()=>{
      const result = await call(action,name);
      if (result.source) await showLink({name:'Подписка · '+caption(name),link:result.source});
      await refresh();
      return action==='revoke'?'Подписка отозвана.':'Подписка опубликована.';
    });
  }

  async function removeService() {
    if (!await confirmDialog('Удалить сервис подписок?',
      'Будут отозваны все подписки этого сервиса, удалены их ключи, службы и созданное правило HTTPS. Certbot и его сертификат останутся на VPS. Действующие профили VPN сохранят доступ.', 'Удалить сервис')) return;
    await run('Удаляем сервис…',async()=>{
      await call('uninstall');
      await refresh();
      return 'Сервис подписок удалён.';
    });
  }
  function draw() {
    if (!current.installed) {
      panel.hidden = st.installed === false;
      content.replaceChildren(setup());
      return;
    }
    const names = Object.keys(current.users);
    const healthy = current.active && current.expires && current.reachable;
    const expiresSoon = current.expires && Date.parse(current.expires) < Date.now()+86400000;
    const renewalError = current.renewal?.ok === false;
    const success = Object.hasOwn(current,'lastSuccess') ? current.lastSuccess
      : (names.length && !current.failed?.length ? current.checked : null);
    const dateTime = seconds => new Date(seconds * 1000).toLocaleString('ru-RU');
    const controls = h('div',{class:'row'},
      h('button',{onclick:()=>run('Обновляем подписки…',()=>refresh('sync'))},'Обновить подписки сейчас'),
      h('button',{onclick:()=>run('Проверяем…',()=>refresh())},'Проверить HTTPS'),
      current.ipMode !== undefined && h('button',{onclick:()=>run('Проверяем продление сертификата…',async()=>{
        await call('renew');
        await refresh();
        return 'Проверка завершена. Certbot продлевает сертификат при необходимости.';
      })},'Проверить продление'),
      !current.active && h('button',{onclick:()=>run('Запускаем…',()=>refresh('restart'))},'Перезапустить службы'),
      (st.mode==='exit' || st.bridge_user) && h('button',{onclick:()=>manage('@exit')},'Подписка выхода'),
      h('button',{class:'danger',onclick:removeService},'Удалить сервис…'));
    content.replaceChildren(...[
      h('div',{class:'pp-summary'},h('strong',{class:healthy?'ok':'fail'},healthy?'HTTPS доступен':!current.active?'Служба остановлена':'Проверьте доступность HTTPS'),h('span',{},current.base)),
      h('p',{class:'hint'},'Сертификат до ' + (current.expires?new Date(current.expires).toLocaleDateString('ru-RU'):'—') +
        ' · Вход ' + current.host),
      current.ipMode !== undefined && h('p',{class:'hint'},(current.ipMode?'Сертификат на IP':'Сертификат на домен')+
        ' · Автопродление каждые 12 часов · Проверка ' + (current.renewal?new Date(current.renewal.time*1000).toLocaleString('ru-RU'):'ожидается')),
      (renewalError || expiresSoon) && h('p',{class:'fail'},(renewalError?'Ошибка автопродления. ':'')+
        (expiresSoon?'До истечения сертификата меньше суток. ':'')+'Проверьте доступность TCP 80 и повторите проверку продления.'),
      !healthy && h('p',{class:'hint'},current.ipMode?'Проверьте IP сервера и доступность порта HTTPS.':'Проверьте DNS и доступность порта сайта с этого компьютера.'),
      current.host !== (server.clientHost || server.host) && h('button',{onclick:()=>run('Меняем адрес…',()=>refresh('host'))},'Применить адрес из настроек'),
      h('p',{class:'hint'},'Сервер обновляет подписки раз в минуту. Ссылки остаются прежними.'),
      names.length > 0 && h('p',{class:'hint'},'Последнее успешное обновление всех подписок — ' +
        (success ? dateTime(success) : 'нет данных')),
      !!current.failed?.length && h('p',{class:'fail'},'Последняя попытка ' +
        (current.checked ? dateTime(current.checked) : '') + ' · Ошибок — ' + current.failed.length),
      !names.length && h('p',{class:'hint'},'Для выдачи ссылки выберите «Подписка» в строке пользователя.'),
      ...names.map(name=>h('div',{class:'pp-entry'},
        h('strong',{},caption(name)),
        h('span',{class:current.failed?.includes(name)||!current.users[name]?'fail':'hint'},!current.users[name]?'Приостановлена':current.failed?.includes(name)?'Ошибка обновления':'Опубликована'),
        h('button',{onclick:()=>manage(name)},'Управлять'))),controls].filter(Boolean));
  }
  run('Проверяем сервис подписок…',()=>refresh(updateHost?'host':'status'), !updateHost);
  return {panel,manage,reload:()=>run('Обновляем подписки…',()=>refresh('sync'))};
}

function renderServerBody(body, server, st, updateHost = false) {
  const tabs=h('nav',{class:'section-tabs','aria-label':'Разделы сервера'});
  const area=h('div',{class:'section-body'});
  const key='view:'+server.id;
  const pages=new Map();
  function add(name,build){
    const button=h('button',{onclick:()=>select(name)},name);
    pages.set(name,{button,build});tabs.append(button);
  }
  function select(name){
    if(!pages.has(name)) name='Обзор VPS';
    sessionStorage.setItem(key,name);
    for(const [label,p] of pages){
      const on=label===name;
      p.button.setAttribute('aria-pressed',String(on));
      if(on && (!p.node || name==='Копии')){
        p.node?.remove();
        p.node=h('section',{},p.build());
        area.append(p.node);
      }
      if(p.node)p.node.hidden=!on;
    }
  }
  body.replaceChildren(tabs,area);
  add('Обзор VPS',()=>[healthNotice(server.id),egressWarning(st),statusPanel(st),
    !st.installed&&installPanel(server,st),
    (st.mode==='exit'||st.bridge_user)&&exitInfoPanel(server,st)]);
  let feeds;
  const subscriptions=()=>feeds ||= subscriptionsPanel(server,st,updateHost);
  if(st.installed && st.mode!=='exit') add('Пользователи',()=>{
    const service=subscriptions();
    return usersPanel(server,st,{reload:service.reload,manage:(...args)=>{select('Подписки');return service.manage(...args);}});
  });
  if(st.mode==='bridge')add('Выходы',()=>exitsPanel(server));
  add('Подписки',()=>subscriptions().panel);
  if(st.installed) add('Резерв SNI',()=>{
    const section=reservePanel(server,st,{h,Reserve,CheckSNI,ListExits,confirmDialog,beginOperation,withHost,servers:state.servers,msg});
    section.open=true;
    return section;
  });
  if(st.network||st.mode==='bridge') add('Сеть',()=>[networkPanel(st.network,server,st.interface_binding,st),st.mode==='bridge'&&directPanel(server)]);
  add('Копии',()=>[pointPanel(server),st.installed&&st.mode!=='exit'&&portablePanel(server,st),
    st.installed&&st.mode!=='exit'&&migratePanel(server,st)]);
  if(st.installed)add('Обслуживание',()=>maintenancePanel(server,st));
  select(updateHost?'Подписки':sessionStorage.getItem(key));
  const hs = state.health[server.id];
  if (!hs || Date.now() - hs.at > HEALTH_EVERY_MS) checkHealth(server.id);
}

function portablePanel(server,st){
  const log=h('div',{class:'log',hidden:true});
  const errorBox=h('div');
  async function run(btn,fn,after){
    const finish=beginOperation(server.id,'maintenance',btn.textContent);
    if(!finish)return;
    log.hidden=false;log.textContent='';errorBox.replaceChildren();
    saveBtn.disabled=restoreBtn.disabled=true;
    try{await fn();await after();finish();}
    catch(e){finish(e);errorBox.replaceChildren(h('p',{class:'error'},msg(e)));}
    finally{saveBtn.disabled=restoreBtn.disabled=false;}
  }
  // Копия нужна мосту и простому серверу: на выходе нет пользователей.
  const saveBtn = h('button', {}, 'Сохранить копию…');
  saveBtn.addEventListener('click', async () => {
    const pw = await passwordDialog('Пароль для копии',
      'В копии будут пользователи, ключи Reality, выходы и сайты напрямую. Без пароля копию не открыть — запишите его отдельно. Не короче 8 символов.', true);
    if (!pw) return;
    const path = await ChooseBackupSave(server.name);
    if (!path) return;
    run(saveBtn, () => BackupServer(server.id, path, pw), () => { log.textContent += `Копия сохранена: ${path}\n`; });
  });
  const restoreBtn = h('button', {}, 'Восстановить из копии…');
  restoreBtn.addEventListener('click', async () => {
    errorBox.replaceChildren();
    let path;
    let info;
    try {
      path = await ChooseBackupOpen();
      if (!path) return;
      info = await InspectBackup(path);
    } catch (e) {
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
      return;
    }
    const keys = h('input', { type: 'checkbox', checked: true, style: 'width:auto;margin-right:6px' });
    const pw = await passwordDialog('Восстановить из копии?',
      `Копия сервера «${info.server}» (${info.host}) от ${new Date(info.created).toLocaleString('ru-RU')}. На этот сервер добавятся её пользователи со своими ключами (UUID)${st.mode === 'bridge' ? ', выходы и сайты напрямую' : ''}; занятые имена пропускаются. Xray перезапустится.`,
      false, h('label', { style: 'cursor:pointer;display:block;margin-top:8px' }, keys,
        'Восстановить и ключи Reality: pbk и sid в ссылках будут как раньше, но ссылки, уже выданные на этом сервере, перестанут работать'));
    if (!pw) return;
    run(restoreBtn, async () => {
      const rep = await RestoreBackup(server.id, path, pw, keys.checked);
      log.textContent += `Добавлены: ${rep.added.join(', ') || 'никто'}.\n`;
      if (rep.skipped.length) log.textContent += `Пропущены, такое имя или UUID уже есть: ${rep.skipped.join(', ')}.\n`;
      if (rep.exits_added.length || rep.direct_added) log.textContent += `Выходов: ${rep.exits_added.join(', ') || 'нет'}; сайтов напрямую: ${rep.direct_added}.\n`;
      rep.ignored.forEach((t) => { log.textContent += `Не восстановлено: ${t}.\n`; });
      log.textContent += `Ключи Reality ${rep.keys ? 'восстановлены' : 'не менялись'}. Новые ссылки — в списке пользователей после «Обновить».\n`;
    }, () => {});
  });
  return h('details',{class:'panel'},h('summary',{},'Переносимая копия с паролем'),
    h('p',{},'Сохраните пользователей и ключи в отдельный файл для другого компьютера или переноса на настроенный сервер.'),
    h('div',{class:'row'},saveBtn,restoreBtn),errorBox,log);
}

function maintenancePanel(server, st) {
  const log = h('div', { class: 'log', hidden: true });
  const errorBox = h('div');
  const buttons = [];
  // Кнопки, которые остаются неактивными и после операций: «Обновить Xray», когда версия последняя.
  const locked = new Set();
  let busy = false;
  const run = async (btn, fn, after) => {
    const finish = beginOperation(server.id, 'maintenance', btn.textContent);
    if (!finish) return;
    errorBox.replaceChildren();
    log.hidden = false;
    log.textContent = '';
    logTarget = log;
    busy = true;
    buttons.forEach((b) => { b.disabled = true; });
    try {
      await fn();
      const note = await after();
      finish(null, typeof note === 'string' ? note : '');
    } catch (e) {
      finish(e);
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
    } finally {
      busy = false;
      buttons.forEach((b) => { b.disabled = locked.has(b); });
    }
  };

  const geoBtn = h('button', {}, 'Обновить списки сайтов');
  geoBtn.addEventListener('click', () => run(geoBtn, () => UpdateGeodata(server.id),
    () => { log.textContent += 'Готово.\n'; }));
  // Когда GitHub недоступен и с компьютера: файлы, скачанные любым способом.
  const geoFileBtn = h('button', {}, 'Списки из файлов…');
  geoFileBtn.addEventListener('click', async () => {
    let paths;
    try {
      paths = await ChooseGeoFiles();
    } catch (e) {
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
      return;
    }
    if (!paths || !paths.length) return;
    run(geoFileBtn, () => UpdateGeodataFromFiles(server.id, paths), () => { log.textContent += 'Готово.\n'; });
  });
  const uninstallBtn = h('button', { class: 'danger' }, 'Очистить VPS…');
  const roleForm = h('div');
  const changeBtn = h('button', {onclick:()=>{
    if(roleForm.childElementCount) { roleForm.replaceChildren(); changeBtn.textContent='Изменить роль…'; return; }
    roleForm.append(installPanel(server,st,true));
    changeBtn.textContent='Отменить смену роли';
  }},'Изменить роль…');
  uninstallBtn.addEventListener('click', async () => {
    const lost = st.mode === 'exit'
      ? 'Мост, который ходит через этот выход, потеряет его.'
      : 'Все выданные ссылки перестанут работать, пользователи и выходы будут удалены.';
    const choice=await modal(close=>{
      const input=h('input',{placeholder:server.host,autocomplete:'off','aria-label':'Подтвердите адрес VPS'});
      const erase=h('button',{class:'danger',disabled:true,onclick:()=>close(input.value)},'Очистить без копии');
      input.oninput=()=>{erase.disabled=input.value!==server.host;};
      return [h('h3',{},'Очистить VPS «'+server.name+'»?'),
        h('p',{},server.host+' · '+lost+' Удалятся настройки Переправы, резерв SNI и подписки панели. Карточка SSH и старые копии останутся.'),
        h('p',{},'По умолчанию сначала создаётся и проверяется зашифрованная копия. Если это не удалось, очистка отменяется.'),
        h('details',{},h('summary',{},'Без резервной копии'),h('p',{class:'warn'},'Последние изменения будут потеряны. Для подтверждения введите '+server.host),input,erase),
        h('div',{class:'modal-actions'},h('button',{onclick:()=>close(null)},'Отмена'),h('button',{class:'primary',onclick:()=>close(true)},'Создать копию и очистить'))];
    });
    if(!choice)return;
    run(uninstallBtn,()=>choice===true?Uninstall(server.id):UninstallWithoutBackup(server.id,choice),()=>viewing(server.id)&&openServer(server.id));
  });
  const xrayBtn = h('button', {}, 'Обновить Xray');
  const xrayInfo = h('p', { class: 'hint', style: 'margin-bottom:8px' });
  let installed = xrayVersion(st.xray.version);
  let latest = null; // null — ещё узнаём, '' — узнать не удалось
  const showXray = () => {
    const upToDate = Boolean(installed && latest && compareVersions(installed, latest) >= 0);
    if (upToDate) locked.add(xrayBtn); else locked.delete(xrayBtn);
    if (!busy) xrayBtn.disabled = upToDate;
    xrayBtn.title = upToDate ? 'На сервере уже последняя версия Xray' : '';
    xrayInfo.textContent = `Xray на сервере: ${installed || 'версия неизвестна'}. `
      + (latest === null ? 'Узнаю последнюю версию...'
        : latest === '' ? 'Последнюю версию узнать не удалось, обновить всё равно можно.'
          : upToDate ? 'Это последняя версия, обновлять не нужно.' : `Можно обновить до ${latest}.`);
  };
  const xrayFileBtn = h('button', {}, 'Xray из файла…');
  xrayFileBtn.addEventListener('click', async () => {
    let path;
    try {
      path = await ChooseXrayFile();
    } catch (e) {
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
      return;
    }
    if (!path) return;
    const ok = await confirmDialog('Поставить Xray из файла?',
      `Xray из «${path.split(/[\\/]/).pop()}» заменит ${installed || 'текущую версию'}. Если рядом с архивом лежит файл .dgst, архив сверится с ним. Xray перезапустится, у подключённых будет короткий обрыв. Если новая версия не примет настройки или не запустится, вернётся старая.`,
      'Поставить');
    if (!ok) return;
    run(xrayFileBtn, () => UpdateXrayFromFile(server.id, path), async () => {
      log.textContent += 'Готово.\n';
      try { installed = xrayVersion((await Status(server.id)).xray.version); } catch { /* останется прежняя */ }
      showXray();
    });
  });
  showXray();
  LatestXray().then((v) => { latest = v; }, () => { latest = ''; }).then(showXray);
  xrayBtn.addEventListener('click', async () => {
    const ok = await confirmDialog('Обновить Xray?',
      `Xray ${latest || 'последней версии'} скачается на этом компьютере и заменит ${installed || 'текущую версию'}. Xray перезапустится, у подключённых будет короткий обрыв. Если новая версия не примет настройки или не запустится, вернётся старая.`,
      'Обновить');
    // Журнал не стираем: в нём итог — обновился Xray или уже был последней версии.
    if (!ok) return;
    run(xrayBtn, () => UpdateXray(server.id), async () => {
      log.textContent += 'Готово.\n';
      try { installed = xrayVersion((await Status(server.id)).xray.version); } catch { /* останется прежняя */ }
      showXray();
    });
  });
  // exitctl ставится на мост и простой сервер; приложение пользуется своей копией,
  // а установленная нужна тем, кто работает в консоли сервера.
  const toolOutdated = st.mode !== 'exit' && st.tool_sha256 && st.bundled_tool_sha256
    && st.tool_sha256 !== st.bundled_tool_sha256;
  const toolBtn = h('button', {}, 'Обновить exitctl на сервере');
  toolBtn.addEventListener('click', () => run(toolBtn, () => UpdateTool(server.id), () => openServer(server.id)));

  // Смена SNI — на мосту, простом сервере и выходе. На мосту и простом сервере те же условия,
  // что при установке; на выходе после смены предложим обновить мост.
  const sniBtn = h('button', {}, 'Сменить SNI…');
  sniBtn.addEventListener('click', async () => {
    const picked = await changeSniDialog(server, st);
    if (!picked) return;
    run(sniBtn, () => SetSNI(server.id, picked.domain, picked.keepOld), async () => {
      log.textContent += picked.keepOld
        ? `Проверено: текущий SNI ${picked.domain}; прежние имена сохранены в списке. Проверьте подключение по старым ссылкам.\n`
        : `Проверено: текущий SNI ${picked.domain}; в списке только это имя.\n`;
      if (st.mode !== 'exit' && !picked.keepOld) {
        log.textContent += 'Выдайте новые ссылки: список пользователей → ссылка/QR.\n';
      }
      let warning;
      try { await SubscriptionPanel(server.id,'sync',''); }
      catch (e) { warning = 'SNI изменён, но публикация PP1 отложена. ' + msg(e); }
      if (viewing(server.id)) openServer(server.id);
      if (st.mode === 'exit' && viewing(server.id)) await offerBridgeUpdate(server, picked.domain);
      if (warning) throw new Error(warning);
      return st.mode === 'exit' && !viewing(server.id)
        ? 'SNI выхода изменён. Проверьте настройки моста' : 'SNI изменён';
    });
  });


  // Списки сайтов нужны мосту и простому режиму: выход маршрутизацию по ним не делает.
  if (st.mode !== 'exit') buttons.push(geoBtn);
  buttons.push(xrayBtn);
  const fileButtons = [xrayFileBtn];
  if (st.mode !== 'exit') fileButtons.unshift(geoFileBtn);
  buttons.push(...fileButtons);
  if (toolOutdated) buttons.push(toolBtn);
  buttons.push(sniBtn);
  buttons.push(uninstallBtn,changeBtn);

  return h('div', { class: 'panel' }, h('h3', {}, 'Обслуживание'), errorBox, xrayInfo,
    st.mode !== 'exit' && h('p', { class: 'hint', style: 'margin-bottom:8px' },
      'Списки сайтов и адресов (geosite, geoip) обычно обновляются на сервере раз в неделю. Если серверу недоступен GitHub, обновляйте их отсюда.'),
    toolOutdated && h('p', { class: 'hint', style: 'margin-bottom:8px' },
      'На сервере старая версия exitctl. Приложению она не мешает, но в консоли сервера будут старые команды.'),
    h('div', { class: 'row' }, buttons.filter((b) => !fileButtons.includes(b) && b!==uninstallBtn && b!==changeBtn)),
    h('details',{},h('summary',{},'Установка из файлов'),
    h('p', { class: 'hint', style: 'margin:10px 0 6px' },
      'Если GitHub не отвечает, приложение возьмёт последние Xray и списки, сохранённые на этом компьютере. '
      + 'Если их нет, скачайте файлы любым способом и выберите их здесь.'),
    h('div', { class: 'row' }, fileButtons), updateHelp(st)), log,
    h('details',{},h('summary',{},'Роль и очистка VPS'),h('p',{class:'hint'},cleanupWarning),
      h('div',{class:'row'},changeBtn,uninstallBtn),roleForm));
}

// Кнопка для установки без GitHub: архив Xray сохраняется на компьютере, после чего установку повторяют.
function xrayImportButton() {
  const note = h('p', { class: 'hint' });
  const btn = h('button', { style: 'margin-top:8px' }, 'Xray из файла…');
  btn.addEventListener('click', async () => {
    try {
      const path = await ChooseXrayFile();
      if (!path) return;
      const info = await ImportXray(path);
      note.textContent = `Сохранено на компьютере: ${info}. Нажмите «Установить» ещё раз.`;
    } catch (e) {
      note.textContent = msg(e);
    }
  });
  return h('div', {}, btn, note);
}

// Номер версии из первой строки `xray version`: «Xray 26.11.9 (Xray, ...) ...» → «26.11.9».
function xrayVersion(line) {
  const m = /^Xray\s+v?(\S+)/.exec(line || '');
  return m ? m[1] : '';
}

// Сравнивает версии вида 26.11.9 по числам: <0, 0, >0.
function compareVersions(a, b) {
  const pa = a.split('.').map((x) => parseInt(x, 10) || 0);
  const pb = b.split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}

// Свёрнутая справка: заголовок и пункты списка.
function helpBlock(title, items) {
  return h('details', { class: 'help' }, h('summary', {}, title),
    h('ul', {}, items.filter(Boolean).map((t) => h('li', {}, t))));
}

function migrateHelp(st) {
  const bridge = st.mode === 'bridge';
  return helpBlock('Как проходит перенос и что изменится у пользователей', [
    `Подготовка: добавьте новый сервер в список и установите на нём ту же роль — ${bridge ? 'мост' : 'простой режим'}. Перенос сам ничего не устанавливает.`,
    bridge
      ? 'Переносятся пользователи с их ключами (UUID), выходы и сайты напрямую. Счётчики трафика не переносятся.'
      : 'Переносятся пользователи с их ключами (UUID). Счётчики трафика не переносятся.',
    'Адрес сервера и SNI в ссылках меняются всегда: у нового сервера они свои.',
    'С ключами Reality (галочка ниже) pbk и sid остаются прежними: пользователю достаточно поменять в клиенте адрес и SNI или импортировать новую ссылку. Без них нужна новая ссылка. Галочку ставьте, если на новом сервере ещё никому не выдавали ссылок: выданные там ссылки перестанут работать.',
    bridge && 'Выход пускает к себе только адрес старого моста. После переноса откройте «Выходы» на новом мосту: у недоступного выхода из списка серверов будет кнопка «Разрешить этот мост на выходе». Выход не из списка придётся открыть вручную на нём самом: ufw allow from АДРЕС_МОСТА to any port ПОРТ_ВЫХОДА proto tcp.',
    'Этот сервер не меняется и продолжает работать, поэтому пользователи могут переходить постепенно. Когда все перешли, снимите с него настройку в «Обслуживании».',
  ]);
}

function updateHelp(st) {
  const ex = st.mode === 'exit';
  return helpBlock('Что меняется при обновлении', [
    'Ссылки, ключи, пользователи и настройки при обновлениях не меняются: пользователям ничего делать не нужно.',
    `«Обновить Xray» перезапускает Xray: связь у всех обрывается на пару секунд, клиенты переподключаются сами${ex ? '' : ', накопленный трафик пользователей сохраняется'}. Если новая версия не примет настройки или не запустится, вернётся старая.`,
    !ex && '«Обновить списки сайтов» меняет только то, какие сайты сервер открывает напрямую. Xray перезапускается так же, с коротким обрывом. Если Xray не примет новые списки, останутся старые.',
    !ex && '«Обновить exitctl на сервере» заменяет только программу для консоли сервера. Xray не перезапускается, клиенты ничего не замечают.',
    ex && 'Если через этот выход ходит мост, во время перезапуска мост ненадолго переключится на другой живой выход или подождёт этот.',
    'Новая версия приложения просто заменяет старый .exe: список серверов хранится отдельно и сохраняется. Уже настроенные серверы она не переустанавливает; возможности, которым нужны новые настройки сервера (например, счётчики трафика), на серверах, поставленных старыми версиями, могут не работать.',
  ]);
}

function migratePanel(server, st) {
  const errorBox = h('div');
  const result = h('div');
  const target = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Куда перенести...'),
    state.servers.filter((s) => s.id !== server.id).map((s) => h('option', { value: s.id }, s.name)));
  const keys = h('input', { type: 'checkbox', style: 'width:auto;margin-right:6px' });
  const btn = h('button', {}, 'Перенести');
  const what = st.mode === 'bridge' ? 'пользователи, выходы и сайты напрямую' : 'пользователи';

  btn.addEventListener('click', async () => {
    const dst = state.servers.find((s) => s.id === target.value);
    if (!dst) {
      errorBox.replaceChildren(h('div', { class: 'error' }, 'Выберите сервер, куда переносить.'));
      return;
    }
    const keysText = keys.checked
      ? ` Ключи Reality на «${dst.name}» заменятся ключами этого сервера: ссылки, уже выданные на «${dst.name}», перестанут работать.`
      : '';
    const ok = await confirmDialog(`Перенести на «${dst.name}»?`,
      `На «${dst.name}» добавятся ${what} этого сервера; у пользователей сохранятся их ключи (UUID). Пользователи с уже занятым именем пропускаются. Xray на «${dst.name}» перезапустится.${keysText}`,
      'Перенести');
    if (!ok) return;
    errorBox.replaceChildren();
    result.replaceChildren(h('p', { class: 'hint' }, 'Переношу...'));
    btn.disabled = true;
    try {
      const rep = await withHost(dst.id, () => MigrateUsers(server.id, dst.id, keys.checked));
      const changed = rep.keys ? 'адрес и SNI' : 'адрес, SNI и ключи Reality (pbk, sid)';
      result.replaceChildren(h('div', { class: 'panel', style: 'margin:10px 0 0' },
        h('p', {}, `Добавлены: ${rep.added.join(', ') || 'никто'}.`),
        rep.skipped.length ? h('p', {}, `Пропущены, такое имя или UUID уже есть: ${rep.skipped.join(', ')}.`) : null,
        rep.exits_added.length || rep.direct_added ? h('p', {}, `Выходов добавлено: ${rep.exits_added.join(', ') || 'нет'}; сайтов напрямую: ${rep.direct_added}.`) : null,
        rep.ignored.map((t) => h('p', { class: 'hint' }, `Не перенесено: ${t}.`)),
        h('p', { class: 'hint' }, `Новые ссылки — в списке пользователей «${dst.name}»: в них изменились ${changed}. Раздайте их пользователям.`)));
    } catch (e) {
      result.replaceChildren();
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
    } finally {
      btn.disabled = false;
    }
  });

  return h('div', { class: 'panel' }, h('h3', {}, 'Перенос на другой сервер'), errorBox,
    h('p', { class: 'hint', style: 'margin-bottom:8px' },
      `Если этот сервер нужно заменить: на новый, уже настроенный сервер переедут ${what}. Этот сервер не изменится.`),
    h('div', { class: 'row', style: 'margin-bottom:8px' }, target, btn),
    h('label', { style: 'cursor:pointer' }, keys,
      'Перенести и ключи Reality, чтобы pbk и sid в ссылках не изменились'),
    migrateHelp(st), result);
}

function directPanel(server) {
  const list = h('div', {}, h('p', { class: 'hint' }, 'Загружаю список...'));
  const errorBox = h('div');
  const input = h('input', { placeholder: 'например gosuslugi.ru' });
  const addBtn = h('button', { class: 'primary' }, 'Добавить');
  const showError = (e) => errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));

  async function load() {
    const domains = (await ListDirect(server.id)) || [];
    list.replaceChildren(domains.length
      ? h('table', {}, h('tbody', {}, domains.map((d) => h('tr', {}, h('td', {}, d),
        h('td', { class: 'actions' }, h('button', { class: 'danger', onclick: () => remove(d) }, 'Убрать'))))))
      : h('p', { class: 'hint' }, 'Своих доменов нет: напрямую идут только сайты из встроенных списков ниже.'));
  }

  async function act(fn) {
    errorBox.replaceChildren();
    addBtn.disabled = true;
    try {
      await fn();
      await load();
    } catch (e) {
      showError(e);
    } finally {
      addBtn.disabled = false;
    }
  }

  function remove(d) {
    act(() => RemoveDirect(server.id, d));
  }

  addBtn.addEventListener('click', () => act(async () => {
    await AddDirect(server.id, input.value);
    input.value = '';
  }));

  load().catch((e) => { list.replaceChildren(); showError(e); });
  return h('div', { class: 'panel' }, h('h3', {}, 'Сайты напрямую'), errorBox,
    h('p', { class: 'hint', style: 'margin-bottom:8px' },
      'Эти домены мост открывает сам, не через выход: например, местный сайт, которого нет во встроенных списках, или сайт, который не пускает зарубежные адреса. Поддомены входят автоматически. Списки меняются без перезапуска Xray.'),
    h('div', { class: 'row', style: 'margin-bottom:10px' }, input, addBtn), list,
    builtinBlock(server));
}

// Встроенные списки моста: категории geosite, доменные зоны, geoip и сети.
function builtinBlock(server) {
  const box = h('div', {}, h('p', { class: 'hint' }, 'Загружаю встроенные списки...'));
  const errorBox = h('div');
  const entry = h('input', { placeholder: 'geosite:категория, domain:зона, geoip:страна или IP/сеть' });
  const addBtn = h('button', {}, 'Добавить в список');
  const [countryField, countryList] = countryInput('');
  const countryBtn = h('button', {}, 'Поставить списки страны');
  const buttons = [addBtn, countryBtn];

  const chip = (v) => h('span', { class: 'chip' }, v,
    h('button', { class: 'chip-x', title: 'Убрать', onclick: () => act(() => ChangeBuiltin(server.id, 'remove', v)) }, '×'));
  function show(data) {
    box.replaceChildren(
      h('p', { class: 'hint', style: 'margin:0 0 4px' }, 'Домены (geosite — готовые списки сайтов, domain — вся зона или домен с поддоменами):'),
      h('div', { class: 'chips' }, data.domains.length ? data.domains.map(chip) : h('span', { class: 'hint' }, 'пусто')),
      h('p', { class: 'hint', style: 'margin:8px 0 4px' }, 'Адреса (geoip — все адреса страны, private — локальные сети):'),
      h('div', { class: 'chips' }, data.ips.length ? data.ips.map(chip) : h('span', { class: 'hint' }, 'пусто')));
  }
  async function act(fn) {
    errorBox.replaceChildren();
    buttons.forEach((b) => { b.disabled = true; });
    try {
      show(await fn());
      return true;
    } catch (e) {
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
      return false;
    } finally {
      buttons.forEach((b) => { b.disabled = false; });
    }
  }
  addBtn.addEventListener('click', async () => {
    if (await act(() => ChangeBuiltin(server.id, 'add', entry.value))) entry.value = '';
  });
  countryBtn.addEventListener('click', async () => {
    const cc = countryField.value.trim().toLowerCase();
    if (!/^[a-z]{2}$/.test(cc)) {
      errorBox.replaceChildren(h('div', { class: 'error' }, 'Код страны — две латинские буквы, например ru или kz.'));
      return;
    }
    const ok = await confirmDialog('Заменить встроенные списки?',
      `Встроенные списки заменятся набором для страны ${COUNTRIES[cc] || cc.toUpperCase()}: её доменная зона, её адреса (geoip) и, если есть, готовый список её сайтов. Ваши правки встроенных списков пропадут, свои домены выше останутся.`, 'Заменить');
    if (ok) act(() => SetCountry(server.id, cc));
  });
  act(() => ListBuiltin(server.id));
  return h('div', { class: 'builtin' },
    h('h4', {}, 'Встроенные списки'),
    h('p', { class: 'hint', style: 'margin-bottom:8px' },
      'Всё, что под них попадает, мост тоже открывает сам. Отсюда их можно посмотреть и исправить, а не только дописать свои домены. Записи geosite и geoip берутся из списков сайтов на сервере (их обновляет «Обслуживание»).'),
    errorBox, box,
    h('div', { class: 'row', style: 'margin-top:10px' }, entry, addBtn),
    h('div', { class: 'row', style: 'margin-top:8px' }, countryField, countryList, countryBtn));
}

function exitInfoPanel(server, st) {
  const box = h('div', {}, h('p', { class: 'hint' }, 'Получаю ссылку...'));
  ExitLink(server.id).then((link) => {
    box.replaceChildren(h('p', { class: 'link' }, link), h('div', { class: 'row' },
      h('button', { onclick: (e) => { ClipboardSetText(link); e.target.textContent = 'Скопировано'; } }, 'Копировать')));
  }).catch((e) => box.replaceChildren(h('div', { class: 'error' }, msg(e))));
  const errorBox = h('div');
  const log = h('div', { class: 'log', hidden: true });
  // Открытие и закрытие перезапускают Xray; журнал остаётся на экране, если в нём есть предупреждение.
  const act = async (btn, fn) => {
    errorBox.replaceChildren();
    log.hidden = false;
    log.textContent = '';
    logTarget = log;
    btn.disabled = true;
    try {
      await fn();
      if (!log.textContent.includes('Внимание')) {
        openServer(server.id);
        return;
      }
      errorBox.replaceChildren(h('div', { class: 'notice' }, 'Готово, но посмотрите предупреждение в журнале ниже. ',
        h('button', { class: 'link-btn', onclick: () => openServer(server.id) }, 'Обновить страницу')));
    } catch (e) {
      errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
      btn.disabled = false;
    }
  };

  if (st.bridge_user) {
    const closeBtn = h('button', {}, 'Закрыть выход для клиентов…');
    closeBtn.addEventListener('click', async () => {
      const ok = await confirmDialog('Закрыть выход для клиентов?',
        `Порт ${st.port || 443} снова будет открыт только для моста, а мост продолжит работать через этот выход как раньше. `
        + 'Остальные пользователи перестанут подключаться, но их ссылки, сроки и накопленный трафик сохранятся на сервере: '
        + 'если открыть выход снова, они вернутся с прежними ссылками. Xray один раз перезапустится.',
        'Закрыть');
      if (ok) act(closeBtn, () => CloseExit(server.id));
    });
    return h('div', { class: 'panel' }, h('h3', {}, 'Выход: ссылка для моста'), errorBox,
      h('p', { class: 'hint', style: 'margin-bottom:8px' },
        'Этот выход открыт и для клиентов. Мост подключается к нему как пользователь «bridge»: не удаляйте и не отключайте его. Ссылка для моста прежняя.'), box,
      h('div', { style: 'margin-top:12px' }, closeBtn,
        h('p', { class: 'hint' }, 'Чтобы к выходу снова подключался только мост.')), log);
  }
  const openBtn = h('button', {}, 'Открыть выход и для клиентов…');
  openBtn.addEventListener('click', async () => {
    const ok = await confirmDialog('Открыть выход для клиентов?',
      'Клиенты смогут подключаться к этому серверу напрямую, без моста, а мост продолжит работать через него как раньше: его ссылка не изменится. '
      + `Порт ${st.port || 443} откроется для всех, а на сервере появятся пользователи, сроки, лимиты и счётчики трафика, как в простом режиме; мост станет пользователем «bridge». `
      + 'Если выход уже открывали и закрывали, вернутся прежние пользователи с прежними ссылками. '
      + 'Учтите: чем больше клиентов знают адрес выхода, тем выше шанс, что его заметят и заблокируют, и тогда мост тоже потеряет этот выход. Xray один раз перезапустится.',
      'Открыть');
    if (ok) act(openBtn, () => OpenExit(server.id));
  });
  return h('div', { class: 'panel' }, h('h3', {}, 'Выход: ссылка для моста'), errorBox,
    h('p', { class: 'hint', style: 'margin-bottom:8px' }, `Порт ${st.port || 443} этого сервера открыт только для адреса моста, указанного при установке.`), box,
    h('div', { style: 'margin-top:12px' }, openBtn,
      h('p', { class: 'hint' }, 'Чтобы клиенты подключались и сюда напрямую, без моста. Ссылка моста при этом не меняется.')), log);
}

function exitsPanel(server) {
  const list = h('div', {}, h('p', { class: 'hint' }, 'Загружаю выходы...'));
  const errorBox = h('div');
  const nameInput = h('input', { placeholder: 'имя, например nl1' });
  const linkInput = h('input', { placeholder: 'vless://...' });
  const addBtn = h('button', { class: 'primary' }, 'Добавить');
  const source = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Взять ссылку с сервера...'),
    state.servers.filter((s) => s.id !== server.id).map((s) => h('option', { value: s.id }, s.name)));
  const showError = (e) => errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));

  const act = async (fn) => {
    errorBox.replaceChildren();
    try {
      await fn();
      await load();
    } catch (e) {
      showError(e);
    }
  };

  async function load() {
    const [data, checks] = await Promise.all([ListExits(server.id), CheckExits(server.id)]);
    const health = Object.fromEntries((checks || []).map((c) => [c.name, c]));
    const exits = data.exits || [];
    if (!exits.length) {
      list.replaceChildren(h('p', { class: 'hint' }, 'Выходов нет: сейчас открываются только сайты, которые мост пускает напрямую, а остальные работать не будут.'));
      return;
    }
    const dead = exits.filter((x) => !health[x.name]?.ok).map((x) => x.name);
    // Выход из списка серверов, до которого мост не достаёт: возможно, его файрвол не знает этот мост.
    const allowButtons = exits.filter((x) => !health[x.name]?.ok).map((x) => {
      const exitServer = state.servers.find((s) => s.host === x.address && s.id !== server.id);
      if (!exitServer) return null;
      return h('button', {
        onclick: async (e) => {
          e.target.disabled = true;
          await act(() => withHost(exitServer.id, () => AllowBridgeOnExit(exitServer.id, server.id)));
        },
      }, `Разрешить этот мост на выходе «${exitServer.name}»`);
    }).filter(Boolean);
    // replaceChildren превращает null в текст «null», поэтому пустые элементы отфильтровываются.
    list.replaceChildren(...[
      dead.length ? h('div', { class: 'notice' }, `Мост не достаёт до: ${dead.join(', ')}. Проверьте адрес выхода и то, что файрвол выхода пускает этот мост (при установке выхода указывается IP моста). Если выход настроен верно, значит соединения режет хостер одного из серверов, и нужен выход в другой сети.`) : null,
      allowButtons.length ? h('div', { class: 'row', style: 'margin-bottom:10px' }, allowButtons) : null,
      h('p', { class: 'hint', style: 'margin-bottom:8px' }, data.pinned ? `Весь трафик идёт через «${data.pinned}».` : 'Автовыбор: самый быстрый живой выход.'),
      h('table', {},
        h('thead', {}, h('tr', {}, ['Имя', 'Адрес', 'Связь с моста', ''].map((t) => h('th', {}, t)))),
        h('tbody', {}, exits.map((x) => h('tr', {},
          h('td', {}, x.name), h('td', {}, `${x.address}:${x.port}`),
          h('td', { class: health[x.name]?.ok ? 'pass' : 'fail' }, health[x.name]?.ok ? `есть, ${health[x.name].ms} мс` : 'нет'),
          h('td', { class: 'actions' },
            data.pinned === x.name
              ? h('button', { onclick: () => act(() => AutoExit(server.id)) }, 'Автовыбор')
              : h('button', { onclick: () => act(() => UseExit(server.id, x.name)) }, 'Только через него'),
            h('button', { class: 'danger', onclick: () => remove(x) }, 'Удалить'))))))].filter(Boolean));
  }

  async function remove(x) {
    const ok = await confirmDialog('Удалить выход?',
      `Трафик перестанет идти через «${x.name}». Xray не перезапускается: соединения, которые шли через этот выход, могут оборваться и переподключатся через другой, у остальных связь не прервётся. На серверах, настроенных старой версией, первое изменение выходов или сайтов напрямую один раз перезапустит Xray.`, 'Удалить');
    if (ok) await act(() => RemoveExit(server.id, x.name));
  }

  source.addEventListener('change', async () => {
    if (!source.value) return;
    errorBox.replaceChildren();
    const exitServer = state.servers.find((s) => s.id === source.value);
    source.value = '';
    if (!exitServer) return;
    source.disabled = addBtn.disabled = linkInput.disabled = true;
    linkInput.value = '';
    errorBox.replaceChildren(h('p', {class:'hint'}, 'Получаем ссылку выхода…'));
    try {
      linkInput.value = await withHost(exitServer.id, () => ExitLink(exitServer.id));
      if (!nameInput.value) nameInput.value = exitServer.name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32) || 'exit-' + (state.servers.indexOf(exitServer) + 1);
      // CheckReach tests SSH. CheckExits tests the actual VPN endpoint after AddExit.
      errorBox.replaceChildren(h('p',{class:'pass'},'Ссылка получена. Нажмите «Добавить», чтобы мост проверил выход.'));
    } catch (e) {
      showError(new Error('Не удалось получить ссылку выхода. ' + msg(e)));
    } finally {
      source.disabled = addBtn.disabled = linkInput.disabled = false;
    }
  });

  addBtn.addEventListener('click', async () => {
    addBtn.disabled = true;
    await act(async () => {
      await AddExit(server.id, linkInput.value, nameInput.value);
      linkInput.value = '';
      nameInput.value = '';
    });
    addBtn.disabled = false;
  });

  load().catch((e) => { list.replaceChildren(); showError(e); });
  return h('div', { class: 'panel' }, h('h3', {}, 'Выходы'), errorBox,
    h('div', { class: 'row', style: 'margin-bottom:6px' }, linkInput, source),
    h('div', { class: 'row', style: 'margin-bottom:10px' }, nameInput, addBtn), list);
}

function checksList(checks) {
  const marks = { pass: 'ОК', warn: 'Внимание', fail: 'Ошибка' };
  return h('ul', { class: 'checks' }, checks.map((c) => h('li', {},
    h('span', { class: c.status }, `${marks[c.status]}: `), c.message)));
}

// Страны для моста: код — для geoip и доменной зоны. Любой другой код можно ввести вручную.
const COUNTRIES = {
  ru: 'Россия', by: 'Беларусь', kz: 'Казахстан', uz: 'Узбекистан', kg: 'Киргизия', tj: 'Таджикистан',
  am: 'Армения', az: 'Азербайджан', ge: 'Грузия', md: 'Молдова', ua: 'Украина', tm: 'Туркменистан',
  tr: 'Турция', ir: 'Иран', cn: 'Китай',
};

function countryInput(value = 'ru') {
  const id = `countries-${Math.random().toString(36).slice(2)}`;
  return [h('input', { list: id, value, maxlength: 2, style: 'width:90px', placeholder: 'ru' }),
    h('datalist', { id }, Object.entries(COUNTRIES).map(([cc, name]) => h('option', { value: cc }, name)))];
}

const MODE_HINTS = {
  simple: 'Один сервер: клиенты подключаются к нему напрямую, и он сам выходит в интернет.',
  bridge: 'Клиенты подключаются сюда. Сайты страны моста открываются напрямую, остальное идёт через выходы, которые вы добавите после установки.',
  exit: 'Сервер за рубежом, через который мост выпускает трафик. Порт для подключений будет открыт только для адреса моста.',
};

const cleanupWarning = 'По умолчанию на ПК будет создана и проверена зашифрованная копия. Затем удалятся настройки Переправы, пользователи, выходы, резерв SNI и подписки PP1. Пакеты и прежний Xray могут остаться. Восстановление запускается из раздела «Копии».';
function installPanel(server, st, changing=false) {
  let chosen = null;
  const allowed = Object.keys(MODE_NAMES).filter((m) => st.capabilities?.[m] && (!changing || m!==st.mode));
  if(changing && !allowed.length) return h('p',{class:'hint'},'Для текущей сети нет другой доступной роли.');
  if (!allowed.length) {
    return h('div', { class: 'panel' }, h('h3', {}, 'Настройка'),
      h('div', { class: 'error' }, 'С этого сервера нет связи ни с зарубежными адресами, ни с ya.ru, поэтому настроить его нельзя. Проверьте сеть сервера и нажмите «Обновить».'));
  }
  if (st.foreign_xray) {
    return h('div', { class: 'panel' }, h('h3', {}, 'Настройка'),
      h('div', { class: 'error' }, 'На этом сервере уже работает Xray с чужими настройками (/usr/local/etc/xray, служба xray). '
        + 'Установка его бы перенастроила, поэтому приложение её не предлагает. Используйте другой сервер или снимите тот Xray сами.'));
  }
  let mode = allowed[0];
  const modeHint = h('p', { class: 'hint' }, MODE_HINTS[mode]);

  // Порт для клиентов (у выхода — для моста). Если 443 занят, предлагаем свободный.
  const tcpBusy = new Map((st.listening || []).filter((l) => l.proto === 'tcp').map((l) => [l.port, l.process || 'другая программа']));
  if(changing) tcpBusy.delete(st.port);
  const freePort = (changing && st.port) || [443, 8443, 2053, 2083, 2087, 2096, 9443].find((p) => !tcpBusy.has(p) && p !== server.port) || 8443;
  const portInput = h('input', { type: 'number', min: 1, max: 65535, value: freePort, style: 'width:110px' });
  const portNote = h('p', { class: 'hint' });
  const showPort = () => {
    const p = Number(portInput.value);
    const parts = [];
    if (tcpBusy.has(443) && p !== 443) parts.push(`Порт 443 занят (${tcpBusy.get(443)}), поэтому предложен ${freePort}: программу на сервере установка не трогает.`);
    if (tcpBusy.has(p)) parts.push(`Порт ${p} занят (${tcpBusy.get(p)}): выберите другой.`);
    if (p !== 443) parts.push('Порт попадёт в ссылки. 443 выглядит естественнее всего, другие порты заметнее, но тоже работают.');
    portNote.textContent = parts.join(' ');
    portNote.className = tcpBusy.has(p) ? 'error' : 'hint';
  };
  portInput.addEventListener('input', showPort);
  showPort();
  const firewallNote = st.ufw === 'active' ? null : h('p', { class: 'hint' },
    `Файрвол ufw ${st.ufw === 'inactive' ? 'выключен' : 'не установлен'}: установка включит его, но сначала разрешит порты, которые уже слушают программы на сервере`
    + ((st.listening || []).some((l) => !l.local) ? ` (${[...new Set((st.listening || []).filter((l) => !l.local).map((l) => `${l.port}/${l.proto}`))].join(', ')})` : '')
    + '. Снятие настройки выключит его обратно.');
  const portBox = h('div', { style: 'margin-top:10px' },
    h('label', { class: 'field', style: 'margin-bottom:4px' },
      h('span', {}, 'Порт для подключений'), portInput),
    portNote, firewallNote);

  const bridgeIp = h('input', { placeholder: 'например 185.0.0.1' });
  const reachBox = h('div');
  const bridgePick = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Мост из списка...'),
    state.servers.filter((s) => s.id !== server.id).map((s) => h('option', { value: s.id }, s.name)));
  bridgePick.addEventListener('change', async () => {
    const bridge = state.servers.find((s) => s.id === bridgePick.value);
    bridgePick.value = '';
    if (!bridge) return;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bridge.host)) bridgeIp.value = bridge.host;
    reachBox.replaceChildren(h('p', { class: 'hint' }, `Проверяю, достаёт ли «${bridge.name}» до этого сервера...`));
    try {
      const rep = await withHost(bridge.id, () => CheckReach(bridge.id, server.id));
      reachBox.replaceChildren(reachNotice(rep, `«${bridge.name}»`, 'этого сервера'));
    } catch (e) {
      reachBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
    }
  });
  const bridgeBox = h('div', { hidden: mode !== 'exit', style: 'margin-top:10px' },
    h('label', { class: 'field', style: 'margin-bottom:4px' },
      h('span', {}, 'IP-адрес моста, который будет подключаться к этому выходу'),
      h('div', { class: 'row' }, bridgeIp, bridgePick)),
    h('p', { class: 'hint' }, 'Если мост уже есть в списке, выберите его: приложение заранее проверит, достаёт ли он до этого сервера.'),
    reachBox);
  const [countryField, countryList] = countryInput();
  const countryBox = h('div', { hidden: mode !== 'bridge', style: 'margin-top:10px' },
    h('label', { class: 'field', style: 'margin-bottom:4px' },
      h('span', {}, 'Страна моста: её сайты и адреса мост открывает сам, без выхода'),
      h('div', { class: 'row' }, countryField, countryList)),
    h('p', { class: 'hint' }, 'Код из двух букв: ru, by, kz… Списки потом можно поправить в «Сайтах напрямую».'));
  const modeRadios = Object.keys(MODE_NAMES).map((m) => {
    const radio = h('input', { type: 'radio', name: 'mode', checked: m === mode, disabled: !allowed.includes(m), style: 'width:auto;margin-right:6px' });
    radio.addEventListener('change', () => {
      mode = m;
      modeHint.textContent = MODE_HINTS[m];
      bridgeBox.hidden = m !== 'exit';
      countryBox.hidden = m !== 'bridge';
      results.replaceChildren();
      choose(null);
    });
    return h('label', { class: allowed.includes(m) ? '' : 'disabled-mode', style: 'margin-right:16px;cursor:pointer' }, radio, MODE_NAMES[m]);
  });
  const log = h('div', { class: 'log', hidden: true });
  const results = h('div');
  const errorBox = h('div');
  const summary = h('p', { class: 'hint' }, 'Домен не выбран.');
  const installBtn = h('button', { class: 'primary', disabled: true }, 'Установить');
  const manual = h('input', { placeholder: 'example.com' });

  const showError = (e) => errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
  const choose = (domain) => {
    chosen = domain;
    summary.textContent = domain ? `Выбран домен: ${domain}` : 'Домен не выбран.';
    installBtn.disabled = !domain;
  };
  const startLog = () => {
    log.hidden = false;
    log.textContent = '';
    logTarget = log;
  };

  const scanBtn = h('button', { class: 'primary' }, 'Подобрать автоматически');
  scanBtn.addEventListener('click', async () => {
    const ok = await confirmDialog('Просканировать соседние адреса?',
      'Приложение обойдёт до 253 соседних адресов в подсети сервера и прочитает их TLS-сертификаты. Это занимает до нескольких минут. Скан чужих адресов может вызвать жалобу хостеру.',
      'Сканировать');
    if (!ok) return;
    errorBox.replaceChildren();
    results.replaceChildren();
    choose(null);
    startLog();
    scanBtn.disabled = true;
    try {
      const rep = await ScanSNI(server.id, mode === 'simple' ? '' : mode);
      renderCandidates(rep);
    } catch (e) {
      showError(e);
    } finally {
      scanBtn.disabled = false;
    }
  });

  function renderCandidates(rep) {
    const candidates = rep.candidates || [];
    if (!candidates.length) {
      results.replaceChildren(h('div', { class: 'error' },
        `В подсети ${rep.subnet} подходящих доменов нет (отброшено имён: ${(rep.rejected || []).length}). Укажите свой домен ниже.`));
      return;
    }
    const items = candidates.map((c, i) => {
      const radio = h('input', { type: 'radio', name: 'sni', checked: i === 0 });
      const box = h('label', { class: `candidate${i === 0 ? ' selected' : ''}` }, radio,
        h('b', {}, c.domain), ` — оценка ${c.score}, ${c.ip}`,
        h('ul', {}, c.reasons.map((r) => h('li', {}, r))));
      radio.addEventListener('change', () => {
        results.querySelectorAll('.candidate').forEach((n) => n.classList.remove('selected'));
        box.classList.add('selected');
        choose(c.domain);
      });
      return box;
    });
    results.replaceChildren(...items);
    choose(candidates[0].domain);
  }

  const checkBtn = h('button', {}, 'Проверить');
  checkBtn.addEventListener('click', async () => {
    errorBox.replaceChildren();
    results.replaceChildren(h('p', { class: 'hint' }, 'Проверяю домен...'));
    choose(null);
    checkBtn.disabled = true;
    try {
      const rep = await CheckSNI(server.id, manual.value);
      const verdicts = { ok: 'Домен подходит.', warn: 'Домен подойдёт, но есть предупреждения.', fail: 'Домен не подходит.' };
      results.replaceChildren(h('div', {}, h('b', { class: rep.verdict === 'ok' ? 'pass' : rep.verdict }, verdicts[rep.verdict]),
        checksList(rep.checks)));
      if (rep.verdict !== 'fail') choose(rep.domain);
    } catch (e) {
      results.replaceChildren();
      showError(e);
    } finally {
      checkBtn.disabled = false;
    }
  });

  installBtn.addEventListener('click', async () => {
    if (mode === 'exit' && !bridgeIp.value.trim()) {
      showError('Укажите IP-адрес моста.');
      return;
    }
    const port = Number(portInput.value);
    if (!(port >= 1 && port <= 65535) || tcpBusy.has(port)) {
      showError(`Порт ${portInput.value} не подходит: ${tcpBusy.has(port) ? 'он занят' : 'нужно число от 1 до 65535'}.`);
      return;
    }
    const ports = mode === 'exit' ? `порт ${port} только для моста ${bridgeIp.value.trim()}` : `порт ${port}`;
    const fw = st.ufw === 'active'
      ? `В файрвол ufw добавятся правила: порт SSH ${server.port} и ${ports}; остальные правила не меняются.`
      : `Будет включён файрвол ufw: открыты останутся порт SSH ${server.port}, ${ports} и порты, которые уже слушают программы на сервере.`;
    const ok = changing ? await confirmDialog(server.name+' · '+MODE_NAMES[st.mode]+' → '+MODE_NAMES[mode],
      server.host+' · '+ports+' · '+chosen+'. '+cleanupWarning+' При сбое новой установки сервер может остаться без VPN.', 'Снять старую роль и установить новую') : await confirmDialog(`Настроить как: ${MODE_NAMES[mode]}?`,
      `На сервер будут установлены Xray и пакеты. ${fw} Программы и настройки, которые уже есть на сервере, установка не трогает. SNI: ${chosen}`,
      'Установить');
    if (!ok) return;
    errorBox.replaceChildren();
    const finish=beginOperation(server.id,'maintenance',changing?'Изменение роли':'Установка');
    if(!finish)return;
    startLog();
    installBtn.disabled = true;
    scanBtn.disabled = true;
    try {
      if(changing) await ChangeRole(server.id,st.mode,mode,chosen,bridgeIp.value,countryField.value,port);
      else await Install(server.id, mode, chosen, bridgeIp.value, countryField.value, port);
      finish();
      if(viewing(server.id)) openServer(server.id);
    } catch (e) {
      finish(e);
      showError(e);
      if (msg(e).includes('Xray из файла')) errorBox.append(xrayImportButton());
      installBtn.disabled = false;
      scanBtn.disabled = false;
    }
  });

  return h('div', { class: 'panel' }, h('h3', {}, 'Настройка'),
    h('div', { style: 'margin-bottom:6px' }, modeRadios), modeHint, bridgeBox, countryBox, portBox,
    h('p', { class: 'hint', style: 'margin-top:10px' }, 'SNI — домен, под который маскируется соединение; лучше брать сайт из той же подсети, что и сервер.'),
    errorBox,
    h('div', { class: 'row', style: 'margin:12px 0' }, scanBtn),
    h('div', { class: 'row', style: 'margin-bottom:12px' }, manual, checkBtn),
    results, summary,
    h('div', { class: 'row', style: 'margin-top:10px' }, installBtn),
    log);
}

async function showLink(user) {
  let qr = null;
  try { qr = await QRCode(user.link); } catch { /* ссылку всё равно показываем */ }
  await modal((close) => [
    h('h3', {}, user.name),
    qr && h('img', { class: 'qr', src: qr, alt: 'QR-код ссылки' }),
    h('p', { class: 'link' }, user.link),
    h('div', { class: 'modal-actions' },
      h('button', { onclick: async (e) => {
        try {
          await ClipboardSetText(user.link);
          e.target.textContent = 'Скопировано';
        } catch { e.target.textContent = 'Выделите ссылку вручную'; }
      } }, 'Копировать'),
      h('button', { class: 'primary', onclick: () => close() }, 'Закрыть')),
  ]);
}

const DISABLED_NAMES = { expired: 'истёк срок', traffic: 'исчерпан трафик', manual: 'отключён вручную' };

// Дата из <input type=date> как конец этого дня по времени компьютера, с поясом: сервер может жить в другом.
function endOfDayISO(date) {
  const off = -new Date(`${date}T23:59:59`).getTimezoneOffset();
  const pad = (n) => String(Math.floor(Math.abs(n))).padStart(2, '0');
  return `${date}T23:59:59${off >= 0 ? '+' : '-'}${pad(off / 60)}:${pad(off % 60)}`;
}

function dateInputValue(ts) {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

function limitsDialog(server, u) {
  return modal((close) => {
    const err = h('p', { class: 'fail', style: 'min-height:1.2em;margin:6px 0 0' });
    const date = h('input', { type: 'date', value: u.expires ? dateInputValue(u.expires) : '' });
    const noDate = h('input', { type: 'checkbox', checked: !u.expires, style: 'width:auto;margin-right:6px' });
    const gb = h('input', { type: 'number', min: '0.1', step: '0.1', value: u.limit ? +(u.limit / 1024 ** 3).toFixed(2) : '' });
    const noLimit = h('input', { type: 'checkbox', checked: !u.limit, style: 'width:auto;margin-right:6px' });
    const sync = () => { date.disabled = noDate.checked; gb.disabled = noLimit.checked; };
    noDate.addEventListener('change', sync);
    noLimit.addEventListener('change', sync);
    sync();
    const quick = (days) => h('button', { onclick: () => {
      const d = new Date(Date.now() + days * 86400000);
      date.value = dateInputValue(d / 1000);
      noDate.checked = false;
      sync();
    } }, `+${days} дн.`);
    const run = async (fn) => {
      err.textContent = '';
      try {
        await fn();
        close(true);
      } catch (e) {
        err.textContent = msg(e);
      }
    };
    const save = () => {
      if (!noDate.checked && !date.value) { err.textContent = 'Выберите дату или отметьте «Без срока».'; return; }
      const amount = noLimit.checked ? 0 : Number(gb.value);
      if (!noLimit.checked && !(amount > 0)) { err.textContent = 'Укажите лимит в гигабайтах или отметьте «Без лимита».'; return; }
      run(() => SetUserLimit(server.id, u.name, noDate.checked ? '' : endOfDayISO(date.value), amount));
    };
    return [
      h('h3', {}, `Ограничения: ${u.name}`),
      h('p', { class: 'hint' }, 'Сервер проверяет их каждые 5 минут. Вышедший за срок или лимит отключается, но его ссылка сохраняется: после продления она снова работает.'),
      h('label', { class: 'field' }, h('span', {}, 'Доступ до (включительно)'),
        h('div', { class: 'row' }, date, quick(30), quick(90))),
      h('label', { style: 'cursor:pointer;display:block;margin-bottom:10px' }, noDate, 'Без срока'),
      h('label', { class: 'field' }, h('span', {}, `Лимит трафика, ГБ (израсходовано ${formatBytes(u.total)})`), gb),
      h('label', { style: 'cursor:pointer;display:block' }, noLimit, 'Без лимита'),
      err,
      h('div', { class: 'modal-actions' },
        h('button', { onclick: () => run(() => ResetUserTraffic(server.id, u.name)) }, 'Обнулить трафик'),
        h('button', { onclick: () => close(false) }, 'Отмена'),
        h('button', { class: 'primary', onclick: save }, 'Сохранить')),
    ];
  });
}

function usersPanel(server, st, feeds) {
  const list = h('div', {}, h('p', { class: 'hint' }, 'Загружаю пользователей...'));
  const errorBox = h('div');
  const nameInput = h('input', { placeholder: 'phone-anna' });
  const addBtn = h('button', { class: 'primary' }, 'Добавить');
  const showError = (e) => errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));

  async function load() {
    try {
      const users = await ListUsers(server.id);
      const activeCount = users.filter((u) => !u.disabled).length;
      list.replaceChildren(h('table', {},
        h('thead', {}, h('tr', {}, ['Имя', 'Трафик', 'Доступ до', ''].map((t) => h('th', {}, t)))),
        h('tbody', {}, users.map((u) => h('tr', { class: u.disabled ? 'off' : null },
          h('td', {}, u.name, u.disabled ? h('small', { class: 'fail', style: 'display:block' }, DISABLED_NAMES[u.disabled] || 'отключён') : null,
            u.name === 'bridge' && st.bridge_user ? h('small', { class: 'hint', style: 'display:block' }, 'это мост') : null),
          h('td', { class: u.limit && u.total >= u.limit ? 'fail' : null },
            formatBytes(u.total), u.limit ? ` из ${formatBytes(u.limit)}` : ''),
          h('td', { class: u.expires && u.expires * 1000 < Date.now() ? 'fail' : null },
            u.expires ? new Date(u.expires * 1000).toLocaleDateString('ru-RU') : '—'),
          h('td', { class: 'actions' },
            h('button', { disabled: !u.link, onclick: () => showLink(u) }, 'Ссылка и QR'),
            h('button', { onclick: () => feeds.manage(u.name === 'bridge' && st.bridge_user ? '@exit' : u.name, !!u.disabled) }, 'Подписка'),
            ...(u.name === 'bridge' && st.bridge_user ? [] : [
              h('button', { onclick: async () => { if (await limitsDialog(server, u)) load(); } }, 'Ограничения'),
              u.disabled
                ? h('button', { onclick: () => toggle(u, true) }, 'Включить')
                : h('button', { onclick: () => toggle(u, false) }, 'Отключить'),
              h('button', { class: 'danger', disabled: !u.disabled && activeCount === 1, onclick: () => remove(u) }, 'Удалить')])))))));
    } catch (e) {
      list.replaceChildren();
      showError(e);
    }
  }

  async function toggle(u, enabled) {
    if (!enabled) {
      const ok = await confirmDialog('Отключить пользователя?',
        `«${u.name}» не сможет подключиться, пока его не включат снова. Ссылка не изменится.`, 'Отключить');
      if (!ok) return;
    }
    errorBox.replaceChildren();
    try {
      await SetUserEnabled(server.id, u.name, enabled);
      feeds.reload();
      await load();
    } catch (e) {
      showError(e);
    }
  }

  async function remove(u) {
    const ok = await confirmDialog('Удалить пользователя?',
      `«${u.name}» больше не сможет подключиться.`, 'Удалить');
    if (!ok) return;
    errorBox.replaceChildren();
    try {
      await RemoveUser(server.id, u.name);
      feeds.reload();
      await load();
    } catch (e) {
      showError(e);
    }
  }

  addBtn.addEventListener('click', async () => {
    errorBox.replaceChildren();
    addBtn.disabled = true;
    try {
      const user = await AddUser(server.id, nameInput.value);
      nameInput.value = '';
      await load();
      if (user.link) await showLink(user);
    } catch (e) {
      showError(e);
    } finally {
      addBtn.disabled = false;
    }
  });

  load();
  return h('div', { class: 'panel' }, h('h3', {}, 'Пользователи'), errorBox,
    h('div', { class: 'row', style: 'margin-bottom:10px' }, nameInput, addBtn),
    h('p', { class: 'hint', style: 'margin-bottom:8px' }, 'Пользователи добавляются, отключаются и удаляются без обрыва связи у остальных. На серверах, настроенных старой версией, первое такое изменение один раз перезапустит Xray. Трафик считается нарастающим итогом: сервер переносит счётчики Xray в учёт каждые 5 минут и перед каждым перезапуском. Срок и лимит тоже проверяются каждые 5 минут.'),
    list);
}

// --- Встроенный клиент
const CLIENT_MODES = {
  proxy: ['Системный прокси', 'Браузеры и большинство программ пойдут через сервер. Включается в настройках системы и выключается при отключении.'],
  local: ['Только локальный прокси', 'Системные настройки не меняются: укажите прокси в нужных программах сами.'],
  tun: ['Весь трафик (TUN)', 'Через сервер идёт всё, включая игры и программы без настроек прокси. Нужны права администратора.'],
};

async function refreshClient() {
  try { state.client = await ClientState(); } catch { state.client = null; }
}

async function openClient(reason, focusMode=false) {
  state.view = 'client';
  state.selected = null;
  await refreshClient();
  if(state.view!=='client')return;
  const failure=typeof reason==='string'?reason:'';
  renderClient(failure);
  if(failure || focusMode) document.querySelector('input[name="cmode"]:checked')?.scrollIntoView({block:'center'});
}

function renderClient(reason='') {
  const cs = state.client || {};
  const saved = cs.saved || {};
  const errorBox = h('div');
  if(reason) errorBox.append(h('div',{class:'error'},reason));
  const showError = (e) => errorBox.replaceChildren(h('div', { class: 'error' }, msg(e)));
  const logBox = h('div', { class: 'log', hidden: !(cs.log || []).length }, (cs.log || []).join('\n'));

  if (cs.running || cs.killSwitch || cs.health==='retry') {
    const offBtn = h('button', { class: 'danger' }, cs.killSwitch?'Отключить VPN и снять блокировку':'Отключиться');
    offBtn.addEventListener('click', async () => {
      offBtn.disabled = true;
      await ClientDisconnect();
      await openClient();
    });
    const mode = cs.tun ? 'tun' : cs.systemProxy ? 'proxy' : 'local';
    render(h('div', {},
      h('div', { class: 'panel' }, h('h3', {}, cs.running?'Клиент запущен':cs.killSwitch?'Сеть заблокирована':'Переподключение'),
        cs.killSwitch && h('p',{class:'notice'},'Kill Switch включён. При остановке ядра блокировка сохраняется до отключения или выхода из приложения.'),
        cs.error && h('p',{class:'error'},cs.error),
        cs.running && h('p',{class:cs.health==='offline'?'warn':'hint'},cs.health==='online'?'HTTPS через прокси доступен':cs.health==='offline'?'Нет ответа по HTTPS. Автовосстановление включено.':'Ожидание проверки HTTPS…'),
        h('p', {class:'hint'}, saved.serverId ? 'Автообновление из панели каждую минуту · ' + (saved.user === '@exit' ? 'Выходная нода' : saved.user) : saved.link?.startsWith('https://') ? 'Подписка Переправы · проверка каждую минуту' : 'Личная ссылка · обновляется вручную'),
        cs.notice && h('p', {class:'hint'}, cs.notice),
        h('div', { class: 'stats' },
          stat('Сервер', `${cs.name || '—'} (${cs.host})`),
          stat('Режим', CLIENT_MODES[mode][0]),
          stat('SOCKS5', `127.0.0.1:${cs.socksPort}`),
          stat('HTTP', `127.0.0.1:${cs.httpPort}`),
          cs.tun && stat('DNS через VPN', cs.dnsServers || '1.1.1.1, 8.8.8.8'),
          !cs.killSwitch && cs.country && stat('Напрямую', COUNTRIES[cs.country] || cs.country.toUpperCase())),
        h('p', { class: 'hint', style: 'margin:8px 0' }, CLIENT_MODES[mode][1]),
        h('div', { class: 'row' }, offBtn)),
      h('details', { class: 'panel' }, h('summary', {}, 'Журнал Xray'), logBox.hidden ? h('p', { class: 'hint' }, 'Пока нет предупреждений и ошибок.') : logBox)));
    return;
  }

  // Откуда ссылка: пользователь сервера из списка или своя ссылка.
  const managed=state.servers.some(s=>s.id===saved.serverId);
  const fromPanel=managed||(!saved.link&&state.servers.length>0);
  const srcServer = h('input', { type: 'radio', name: 'csrc', checked: fromPanel, style: 'width:auto;margin-right:6px' });
  const srcLink = h('input', { type: 'radio', name: 'csrc', checked: !fromPanel, style: 'width:auto;margin-right:6px' });
  const serverSel = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Сервер...'),
    state.servers.map((s) => h('option', { value: s.id }, s.name)));
  const userSel = h('select', { style: 'width:auto', disabled: true }, h('option', { value: '' }, 'Пользователь...'));
  const linkInput = h('textarea', { rows: 3, spellcheck:'false', autocomplete:'off', placeholder: 'https://…/….pp#pp1=… или vless://…', style: 'width:100%' });
  const personal = h('details', {style:'margin:0 0 12px 22px',open:srcLink.checked && !saved.link},h('summary',{},saved.link && !saved.serverId ? 'Показать или заменить сохранённую ссылку' : 'Вставить ссылку'),linkInput,
    h('p',{class:'hint'},'Подписка доверенного администратора может менять адрес и ключи VPN. Храните ссылку в секрете.'));
  srcLink.addEventListener('change', () => { personal.open = true; linkInput.focus(); });
  srcServer.addEventListener('change', () => { personal.open = false; });
  if (!managed && saved.link) linkInput.value = saved.link;
  let users = [];
  let revision = 0;
  const exitMode = h('input', {type:'checkbox', checked:saved.user === '@exit', style:'width:auto'});
  const loadUsers = async (preselect) => {
    const request = ++revision;
    const id = serverSel.value;
    userSel.replaceChildren(h('option', { value: '' }, 'Загружаю...'));
    userSel.disabled = true;
    users = [];
    if (!serverSel.value) {
      userSel.replaceChildren(h('option', { value: '' }, 'Пользователь...'));
      return;
    }
    try {
      const rows = exitMode.checked ? [{name:'@exit',link:await ExitLink(id)}] : await ListUsers(id);
      if (request !== revision) return;
      users = (rows || []).filter((u) => !u.disabled && u.link);
      userSel.replaceChildren(h('option', { value: '' }, users.length ? 'Пользователь...' : 'Нет активных пользователей'),
        ...users.map((u) => h('option', { value: u.name }, u.name === '@exit' ? 'Выходная нода' : u.name)));
      if (users.length === 1 && (!preselect || preselect === users[0].name)) userSel.value = users[0].name;
      userSel.disabled = !users.length;
      if (preselect && users.some((u) => u.name === preselect)) userSel.value = preselect;
    } catch (e) {
      if (request !== revision) return;
      userSel.replaceChildren(h('option', { value: '' }, 'Не удалось загрузить'));
      showError(e);
    }
  };
  serverSel.addEventListener('change', () => { srcServer.checked = true; errorBox.replaceChildren(); loadUsers(); });
  linkInput.addEventListener('input', () => { srcLink.checked = true; });
  exitMode.addEventListener('change', () => { srcServer.checked = true; loadUsers(); });
  if (saved.serverId && state.servers.some((s) => s.id === saved.serverId)) {
    serverSel.value = saved.serverId;
    loadUsers(saved.user);
  }

  let mode = saved.tun ? 'tun' : (saved.systemProxy === false && saved.link) ? 'local' : 'proxy';
  const modeHint = h('p', { class: 'hint' });
  const adminBox = h('div');
  const kill=h('input',{type:'checkbox',checked:!!saved.killSwitch,style:'width:auto;margin-right:6px'});
  const killBox=h('div',{},h('label',{},kill,'Kill Switch · блокировать трафик вне VPN'),
    h('p',{class:'hint'},'Нужен IPv4 сервера. Исключения и доступ к локальной сети приостанавливаются. Отключение VPN или выход из приложения снимает блокировку. На Linux нужны nftables и подтверждение прав.'));
  const dnsInput = h('input', {value: saved.dnsServers || '', placeholder: '1.1.1.1, 8.8.8.8'});
  const sitesInput = h('textarea', {rows: 3, placeholder: 'example.org\n192.168.1.0/24'}, saved.directSites || '');
  const appsInput = h('textarea', {rows: 3, placeholder: 'chrome.exe\ntelegram.exe'}, saved.directApps || '');
  const appsBox = h('div', {}, h('h4', {}, 'Приложения напрямую (TUN)'), appsInput,
    h('p', {class: 'hint'}, 'Имена процессов, по одному на строку. Определение процесса зависит от ОС и ядра.'));
  const picker = h('select', {multiple: true, size: 6, style: 'width:100%'});
  const pickBox = h('div', {hidden: true});
  const refreshApps = h('button', {}, 'Выбрать запущенные приложения');
  const addApps = h('button', {}, 'Добавить выбранные');
  refreshApps.addEventListener('click', async () => {
    refreshApps.disabled = true;
    try { const names = await ClientProcesses(); picker.replaceChildren(...(names || []).map(name => h('option',{value:name},name))); pickBox.hidden = false; }
    catch(e) { showError(e); } finally { refreshApps.disabled = false; }
  });
  addApps.addEventListener('click', () => {
    const names = new Set(appsInput.value.split(/[,;\r\n]+/).map(s=>s.trim()).filter(Boolean));
    for (const option of picker.selectedOptions) names.add(option.value);
    appsInput.value = [...names].join('\n'); pickBox.hidden = true;
  });
  pickBox.append(picker, addApps); appsBox.append(refreshApps, pickBox);
  const exclusionsBox = h('div', {}, h('h4', {}, 'Сайты и IP напрямую'), sitesInput,
    h('p', {class: 'hint'}, 'Домены (включая поддомены), IP или CIDR. Не вставляйте URL. DNS внутри TUN остаётся через VPN.'), appsBox);
  const dnsBox = h('div', {}, h('h4', {}, 'DNS через VPN (TUN)'), dnsInput,
    h('p', {class: 'hint'}, 'IPv4-адреса резолверов через запятую (до 4). Пустое поле — стандартные DNS. Это не гарантирует отсутствие всех DNS-утечек.'));
  const showMode = () => {
    killBox.hidden=mode!=='tun';
    appsBox.hidden = mode !== 'tun';
    dnsBox.hidden = mode !== 'tun';
    modeHint.textContent = CLIENT_MODES[mode][1];
    adminBox.replaceChildren();
    if (mode === 'tun' && !cs.tunReady) {
      const btn = h('button', {}, cs.os === 'windows' ? 'Перезапустить от администратора' : 'Дать права для TUN');
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        try {
          await ClientEnableTUN();
          await refreshClient();
          renderClient();
        } catch (e) {
          showError(e);
          btn.disabled = false;
        }
      });
      adminBox.replaceChildren(h('div', { class: 'notice' }, `${cs.tunHint} `, btn));
    }
  };
  const modeRadios = Object.entries(CLIENT_MODES).map(([key, [label]]) => {
    const r = h('input', { type: 'radio', name: 'cmode', checked: key === mode, style: 'width:auto;margin-right:6px' });
    r.addEventListener('change', () => { mode = key; errorBox.replaceChildren(); showMode(); });
    return h('label', { style: 'margin-right:16px;cursor:pointer' }, r, label);
  });
  showMode();

  const countryOn = h('input', { type: 'checkbox', checked: !!saved.country, style: 'width:auto;margin-right:6px' });
  const [countryField, countryList] = countryInput(saved.country || 'ru');
  const showSplit=()=>{
    const strict=mode==='tun'&&kill.checked;
    exclusionsBox.hidden=strict;
    countryOn.disabled=countryField.disabled=strict;
  };
  kill.addEventListener('change',showSplit);
  for(const label of modeRadios)label.addEventListener('change',showSplit);
  showSplit();

  const connectBtn = h('button', {}, 'Подключиться');
  connectBtn.addEventListener('click', async () => {
    errorBox.replaceChildren();
    let link = '';
    let serverId = '';
    let user = '';
    if (srcServer.checked) {
      const u = users.find((x) => x.name === userSel.value);
      if (!u) { showError('Выберите сервер и пользователя или вставьте ссылку.'); return; }
      link = u.link; serverId = serverSel.value; user = u.name;
    } else {
      link = linkInput.value.trim();
      if (!link) { showError('Вставьте подписку Переправы или ссылку VLESS.'); return; }
    }
    connectBtn.disabled = true;
    connectBtn.textContent = 'Подключаюсь...';
    logTarget = null;
    try {
      await ClientConnect({
        link, serverId, user, systemProxy: mode === 'proxy', tun: mode === 'tun',
        killSwitch:mode==='tun'&&kill.checked,
        country: countryOn.checked ? countryField.value.trim().toLowerCase() : '',
        dnsServers: dnsInput.value.trim(),
        directSites: sitesInput.value.trim(), directApps: appsInput.value.trim(),
      });
      await refreshClient();
      if(state.view==='client'){
        if(state.client?.running)goHome();else renderClient();
      }
    } catch (e) {
      showError(e);
      connectBtn.disabled = false;
      connectBtn.textContent = 'Подключиться';
    }
  });

  render(h('div', {},
    h('div', { class: 'panel' }, h('h3', {}, 'Подключение с этого компьютера'),
      h('p', { class: 'hint', style: 'margin-bottom:10px' },
        'Встроенный клиент: Xray запускается на этом компьютере и подключается к вашему серверу, отдельная программа вроде v2rayN не нужна. При первом подключении Xray скачается с GitHub.'),
      !!state.servers.length&&h('label', { style: 'display:block;cursor:pointer;margin-bottom:6px' }, srcServer, 'Из панели · автообновление ссылки'),
      !!state.servers.length&&h('label', {style:'display:block;margin:8px 22px'}, exitMode, ' Подключаться напрямую к выходной ноде'),
      !!state.servers.length&&h('div', { class: 'row', style: 'margin:0 0 12px 22px' }, serverSel, userSel),
      h('label', { style: 'display:block;cursor:pointer;margin-bottom:6px' }, srcLink, 'Подписка Переправы или своя ссылка VLESS'),
      personal,
      errorBox,
      h('h4', {}, 'Режим'),
      h('div', { style: 'margin-bottom:6px' }, modeRadios), modeHint, adminBox, killBox,
      h('p',{class:'hint'},'Клиент проверяет HTTPS через прокси каждые 15 секунд и переподключается при сбоях, смене сети и после сна.'),
      h('details', {class:'client-options'}, h('summary',{},'DNS и исключения маршрутизации'),
      dnsBox,
      exclusionsBox,
      h('label', { style: 'display:block;cursor:pointer;margin-top:12px' }, countryOn,
        'Сайты страны открывать напрямую, мимо сервера: ', countryField, countryList),
      h('p', { class: 'hint' }, 'Мост уже открывает сайты своей страны напрямую.')),
      h('div', { class: 'row', style: 'margin-top:12px' }, connectBtn)),
    cs.error ? h('div', { class: 'panel' }, h('div', { class: 'error' }, cs.error), logBox) : null));
}

EventsOn('client', async () => {
  await refreshClient();
  if (state.view === 'client') renderClient();
  else if(state.view==='empty')renderEmpty();
  else if(state.view==='history')showHistory();
  else updateSide();
});

EventsOn('log', (line) => {
  if (!logTarget) return;
  logTarget.textContent += `${line}\n`;
  logTarget.scrollTop = logTarget.scrollHeight;
});

(async () => {
  try {
    await refreshServers();
    await refreshClient();
    renderEmpty();
  } catch (e) {
    render(h('div', { class: 'error' }, msg(e)));
    return;
  }
  watchAlerts(()=>{
    if(state.healthRunning)recheck=true;
    else checkAllHealth();
  });
  checkAllHealth();
})();
