/* nfqws2 WebUI - diagnostics */

let diagRam = '';
let argsRaw = '';

/* X-Ray: what nfqws2 did with one probe request, read from the debug log.
   Without an active debug log the backend reports off/restart and the card
   offers the switch + restart instead of an empty list. */
let xrayInfo = null, xrayPulseInfo = null, xrayTrigger = null, xrayEvents = [], xrayCounts = null, xrayDelta = null;
let xrayPulsing = false, xrayLive = false, xrayLiveTimer = null, xrayOffset = 0, xrayToken = 0;
const XRAY_EVENT_META = {
  host: ['info', 'globe', 'Домен'],
  profile: ['info', 'shield', 'Профиль'],
  fake: ['info', 'shield', 'Фейк-пакет'],
  split: ['info', 'tune', 'Разрез'],
  fool: ['info', 'tune', 'Маскировка'],
  ttl: ['info', 'tune', 'TTL'],
  badsum: ['warn', 'warn', 'Bad checksum'],
  raw: ['info', 'auto', 'Raw-отправка'],
  retrans: ['warn', 'warn', 'Повтор'],
  warn: ['warn', 'warn', 'Предупреждение'],
  err: ['fail', 'error', 'Ошибка']
};

function xrayFmtBytes(n){
  n = Math.max(0, Number(n) || 0);
  if(n >= 1048576) return (n / 1048576).toFixed(1) + ' ' + t('МБ');
  if(n >= 1024) return (n / 1024).toFixed(1) + ' ' + t('КБ');
  return n + ' ' + t('Б');
}

function xrayLine(line){
  const p = String(line).split('\t');
  if(p[0] === 'XRAY_STATE'){
    xrayInfo = {running: +p[1] || 0, logLevel: +p[2] || 0, debugActive: +p[3] || 0, queue: +p[4] || 0,
      pkts: +p[5] || 0, bytes: +p[6] || 0, drops: +p[7] || 0, logSize: +p[8] || 0};
    if(!xrayPulsing && !xrayLive) xrayOffset = xrayInfo.logSize;
    renderXray();
  } else if(p[0] === 'XRAY_PULSE'){
    xrayPulseInfo = {status: p[1] || '', detail: p[2] || ''};
    renderXray();
  } else if(p[0] === 'XRAY_TRIGGER'){
    xrayTrigger = {status: p[1] || '', detail: p[2] || '', domain: p[3] || ''};
    renderXray();
  } else if(p[0] === 'XRAY_EVENT'){
    xrayEvents.push({kind: p[1] || 'info', text: p[2] || ''});
    if(xrayEvents.length > 60) xrayEvents.shift();
    renderXray();
  } else if(p[0] === 'XRAY_COUNTS'){
    xrayCounts = {modified: +p[1] || 0, unmodified: +p[2] || 0, dropped: +p[3] || 0};
    renderXray();
  } else if(p[0] === 'XRAY_DELTA'){
    xrayDelta = {pkts: +p[1] || 0, bytes: +p[2] || 0, drops: +p[3] || 0};
    renderXray();
  } else if(p[0] === 'XRAY_EVENTS'){
    xrayOffset = +p[1] || 0;
  }
}

function renderXray(){
  const st = $('xray-state');
  if(st){
    if(!xrayInfo) st.textContent = '';
    else if(!xrayInfo.running) st.textContent = t('Служба остановлена');
    else {
      const head = xrayInfo.debugActive ? t('Служба запущена · отладка включена') : t('Служба запущена · отладка выключена');
      st.textContent = head + ' · ' + t('NFQUEUE: пакетов {0} · {1} · сбросов {2}',
        xrayInfo.pkts, xrayFmtBytes(xrayInfo.bytes), xrayInfo.drops);
    }
  }
  const hint = $('xray-hint');
  const dbgRow = $('xray-debug-row');
  let hintText = '';
  let hintCls = 'info';
  let showDbg = false;
  if(xrayPulseInfo && (xrayPulseInfo.status === 'off' || xrayPulseInfo.status === 'restart')){
    hintText = xrayPulseInfo.detail; hintCls = 'warn'; showDbg = true;
  } else if(xrayPulseInfo && (xrayPulseInfo.status === 'stopped' || xrayPulseInfo.status === 'no_probe' || xrayPulseInfo.status === 'error')){
    hintText = xrayPulseInfo.detail; hintCls = 'warn';
  } else if(xrayInfo && xrayInfo.running && !xrayInfo.debugActive){
    hintText = xrayInfo.logLevel === 1
      ? t('Отладка включена в конфиге, но служба запущена без неё — перезапустите службу.')
      : t('Отладка выключена: включите подробный журнал и перезапустите службу.');
    hintCls = 'warn'; showDbg = true;
  }
  if(hint){
    hint.hidden = !hintText;
    hint.textContent = hintText;
    hint.className = 'helper' + (hintText ? ' ' + hintCls : '');
  }
  if(dbgRow) dbgRow.hidden = !showDbg;
  const btn = $('xray-pulse-btn');
  if(btn){
    btn.disabled = xrayPulsing;
    btn.setAttribute('aria-busy', xrayPulsing ? 'true' : 'false');
    if(xrayPulsing && !btn.dataset.origHtml){
      btn.dataset.origHtml = btn.innerHTML || '';
      btn.innerHTML = '<span class="spinner xs"></span><span>' + esc(t('Проверяем…')) + '</span>';
    } else if(!xrayPulsing && btn.dataset.origHtml !== undefined){
      btn.innerHTML = btn.dataset.origHtml;
      delete btn.dataset.origHtml;
    }
  }
  const list = $('xray-list');
  if(!list) return;
  let html = '';
  if(xrayTrigger){
    const isOk = xrayTrigger.status === 'ok';
    const cls = isOk ? 'ok' : (xrayTrigger.status === 'fail' ? 'bad' : 'warn');
    const ic = isOk ? 'check' : (xrayTrigger.status === 'fail' ? 'close' : 'warn');
    const detail = isOk ? t('Ответ за {0} мс', xrayTrigger.detail)
      : t('Причина: {0}', t(PROBE_REASON[xrayTrigger.detail] || xrayTrigger.detail));
    html += '<div class="list-item two-line">' +
      '<span class="status ' + cls + '">' + icon(ic, 's16') + '</span>' +
      '<span class="li-text"><span class="li-primary truncate">' + esc(t('Импульс: {0}', xrayTrigger.domain)) + '</span>' +
      '<span class="li-secondary">' + esc(detail) + '</span></span></div>';
  }
  if(xrayCounts){
    html += '<div class="list-item">' +
      '<span class="status info">' + icon('info', 's16') + '</span>' +
      '<span class="li-text"><span class="li-primary">' + esc(t('Пакеты: изменено {0} · без изменений {1} · отброшено {2}',
        xrayCounts.modified, xrayCounts.unmodified, xrayCounts.dropped)) + '</span></span></div>';
  }
  if(xrayDelta){
    html += '<div class="list-item">' +
      '<span class="status info">' + icon('refresh', 's16') + '</span>' +
      '<span class="li-text"><span class="li-primary">' + esc(t('NFQUEUE за импульс: +{0} пакетов · +{1} · сбросов +{2}',
        xrayDelta.pkts, xrayFmtBytes(xrayDelta.bytes), xrayDelta.drops)) + '</span></span></div>';
  }
  for(const ev of xrayEvents){
    const meta = XRAY_EVENT_META[ev.kind] || ['info', 'info', 'Событие'];
    html += '<div class="list-item two-line">' +
      '<span class="status ' + meta[0] + '">' + icon(meta[1], 's16') + '</span>' +
      '<span class="li-text"><span class="li-primary">' + esc(t(meta[2])) + '</span>' +
      '<span class="li-secondary li-mono truncate">' + esc(ev.text) + '</span></span></div>';
  }
  if(!html){
    html = '<div class="list-item"><span class="li-text"><span class="li-secondary">' +
      esc(t('Нажмите «Импульс»: запрос к youtube.com покажет, что nfqws2 с ним сделал.')) + '</span></span></div>';
  }
  setHTML('xray-list', html, false);
}

async function xrayState(){
  const r = await ctlx(['xray', 'state'], 15000);
  if(!r.code && r.out) r.out.split('\n').forEach(xrayLine);
  else renderXray();
}

async function xrayPulse(){
  if(xrayPulsing) return;
  xrayPulsing = true;
  const token = ++xrayToken;
  xrayPulseInfo = null; xrayTrigger = null; xrayEvents = []; xrayCounts = null; xrayDelta = null;
  renderXray();
  const r = await ctlx(['xray', 'pulse'], 30000, l => { if(token === xrayToken) xrayLine(l); });
  if(token !== xrayToken) return;
  if(r.code && !xrayPulseInfo) xrayPulseInfo = {status: 'error', detail: errText(r, 'Не удалось выполнить импульс')};
  xrayPulsing = false;
  renderXray();
}

function xraySetLive(on){
  xrayLive = !!on;
  if(xrayLiveTimer){ clearTimeout(xrayLiveTimer); xrayLiveTimer = null; }
  if(xrayLive){
    if(xrayInfo && xrayInfo.logSize) xrayOffset = xrayInfo.logSize;
    xrayLiveTick();
  }
}

/* Recursive timeout rather than setInterval: the project keeps a single
   interval (the status poll), and a hidden page should not queue requests. */
async function xrayLiveTick(){
  if(!xrayLive) return;
  if(xrayLiveTimer){ clearTimeout(xrayLiveTimer); xrayLiveTimer = null; }
  if(currentPage !== 'diag' || document.hidden) return;
  if(!xrayPulsing){
    const token = xrayToken;
    if(xrayInfo && xrayInfo.running && xrayInfo.debugActive){
      const r = await ctlx(['xray', 'events', String(xrayOffset)], 15000, l => { if(token === xrayToken) xrayLine(l); });
      if(r.code) await xrayState();
    } else {
      await xrayState();
    }
  }
  if(xrayLive && currentPage === 'diag' && !document.hidden) xrayLiveTimer = setTimeout(xrayLiveTick, 2000);
}

document.addEventListener('visibilitychange', () => {
  if(document.hidden){
    if(xrayLiveTimer){ clearTimeout(xrayLiveTimer); xrayLiveTimer = null; }
  } else if(currentPage === 'diag' && xrayLive && !xrayLiveTimer){
    xrayLiveTick();
  }
});

async function xrayEnableDebug(){
  const r = await withBusy(['set', 'LOG_LEVEL', '1']);
  if(r.code){ toast(errText(r, 'Не удалось сохранить')); return; }
  if(S.running) await act('restart');
  else toast(t('Сохранено'));
  await xrayState();
}

function renderArgs(){
  if(!$('args')) return;
  const header = (S && S.running && S.pid)
    ? 'PID ' + S.pid + (diagRam ? ' · RAM: ' + diagRam : '') + '\n\n'
    : '';
  $('args').textContent = header + (argsRaw || t('Служба ещё не запускалась'));
}

function diagInit(){
  diagRam = ''; argsRaw = ''; doctor(); loadArgs();
  if($('xray-live')) $('xray-live').checked = xrayLive;
  xrayState();
  if(xrayLive && !xrayLiveTimer) xrayLiveTick();
}
async function doctor(){
  setHTML('doc', '<div class="list-item"><span class="spinner"></span>' +
    '<span class="li-text"><span class="li-secondary">' + esc(t('Проверка ядра и правил…')) + '</span></span></div>', false);
  const r = await ctlx(['doctor'], 30000);
  if(!r.code && r.out){
    const match = r.out.split('\n').map(l => l.split('\t')).find(([_, n]) => n === 'ОЗУ' || n === 'RAM');
    diagRam = match && match[2] ? match[2] : '';
    renderArgs();
  }
  setHTML('doc', statusRows(r.code ? '' : r.out) || '<div class="list-item"><span class="li-text"><span class="li-secondary">' +
    esc(r.code ? errText(r, 'Проверка не удалась') : t('Нет данных')) + '</span></span></div>');
}
async function loadArgs(){
  $('args').textContent = t('Загрузка…');
  const r = await ctlx(['get-logs', 'args', '5']);
  argsRaw = (r.code ? errText(r, 'Нет данных') : r.out).trim();
  renderArgs();
}
async function copyArgs(){
  await copyText($('args').textContent, t('Аргументы скопированы'), t('Не удалось скопировать: выделите текст вручную'));
}
