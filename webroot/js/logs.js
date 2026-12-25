/* nfqws2 WebUI - logs screen */

const LOG_SOURCES = [['summary', 'Краткая статистика'], ['service', 'Служба'], ['nfqws', 'Процесс'],
  ['auto', 'Автообучение'], ['debug', 'Отладка']];
let logSource = store.get('nfq_log_src') || 'service', logLines = '100', logErrors = false, logLoadToken = 0;
if(!LOG_SOURCES.some(s => s[0] === logSource)) logSource = 'service';
function renderLogChips(){
  const src = t((LOG_SOURCES.find(s => s[0] === logSource) || LOG_SOURCES[1])[1]);
  const sum = logSource === 'summary';
  $('log-chips').innerHTML =
    '<button type="button" class="chip dropdown state" aria-haspopup="menu" aria-expanded="false" aria-label="' + esc(t('Журнал: {0}', src)) + '"' +
      ' onclick="pickLogSource(this)"><span>' + esc(src) + '</span>' + icon('caret', 's18') + '</button>' +
    (sum ? '' :
      '<button type="button" class="chip dropdown state" aria-haspopup="menu" aria-expanded="false" aria-label="' + esc(t('Показывать строк: {0}', logLines)) + '"' +
        ' onclick="pickLogLines(this)"><span>' + esc(t('{0} строк', logLines)) + '</span>' + icon('caret', 's18') + '</button>' +
      '<button type="button" class="chip filter state' + (logErrors ? ' selected' : '') + '" aria-pressed="' + logErrors + '" onclick="toggleLogErrors()">' +
        '<span class="chip-check">' + icon('check', 's18') + '</span><span>' + esc(t('Ошибки')) + '</span></button>');
}
function pickLogSource(anchor){
  openMenu(anchor, LOG_SOURCES.map(([k, label]) => ({
    label: t(label), icon: k === logSource ? 'check' : '',
    onClick: () => { logSource = k; store.set('nfq_log_src', k); loadLog(); }
  })));
}
function pickLogLines(anchor){
  openMenu(anchor, ['100', '300', '1000'].map(n => ({
    label: t('{0} строк', n), icon: n === logLines ? 'check' : '',
    onClick: () => { logLines = n; loadLog(); }
  })));
}
function toggleLogErrors(){ logErrors = !logErrors; loadLog(); }
const STATUS_MAP = {ok: ['ok', 'check'], warn: ['warn', 'warn'], fail: ['bad', 'error'], info: ['info', 'info']};
function statusRows(text){
  return text.trim().split('\n').filter(Boolean).map(l => l.split('\t')).map(([s, n, d]) => {
    const m = STATUS_MAP[s] || STATUS_MAP.info;
    return '<div class="list-item' + (d ? ' two-line' : '') + '">' +
      '<span class="status ' + m[0] + '">' + icon(m[1], 's16') + '</span>' +
      '<span class="li-text"><span class="li-primary">' + esc(n || '') + '</span>' +
      (d ? '<span class="li-secondary">' + esc(d) + '</span>' : '') + '</span></div>';
  }).join('');
}
async function loadLog(){
  const tok = ++logLoadToken;
  renderLogChips();
  const sum = logSource === 'summary';
  $('lg').hidden = sum;
  $('lg-sum').hidden = !sum;
  if(sum){
    const r = await ctlx(['get-logs', 'summary'], 30000);
    if(tok !== logLoadToken) return;
    setHTML('lg-sum', statusRows(r.code ? '' : r.out) || '<div class="list-item"><span class="li-text"><span class="li-secondary">' +
      esc(r.code ? errText(r, 'Не удалось прочитать журнал') : t('Нет данных')) + '</span></span></div>');
    return;
  }
  const lg = $('lg');
  if(lg) lg.textContent = t('Загрузка…');
  const r = await ctlx(['get-logs', logSource, logLines].concat(logErrors ? ['errors'] : []), 30000);
  if(tok !== logLoadToken) return;
  const text = (r.code ? errText(r, 'Не удалось прочитать журнал') : r.out).replace(/\s+$/, '') || t('Журнал пуст');
  lg.innerHTML = text.length < 150000 ? highlight(text, 'log') : esc(text);
  lg.classList.remove('appear'); void lg.offsetWidth; lg.classList.add('appear');
  lg.scrollTop = lg.scrollHeight;
}
async function exportLogs(){
  const targetDir = await promptSaveDir('Экспорт журналов');
  if(!targetDir) return;
  const r = await runAction(window.ksu ? ['export-logs', targetDir, 'path'] : ['export-logs'], 'Не удалось экспортировать журналы', {ms: 30000});
  if(!r) return;
  const parts = r.out.trim().split('\n')[0].split('\t');
  const filename = parts[0] || ('nfqws2-logs-' + Date.now() + '.tar');
  const filePath = parts[1] || '';
  const b64Data = parts[2] || '';
  if(b64Data){
    const blob = b64toBlob(b64Data, 'application/x-tar');
    await exportBlobFile(blob, filename, 'application/x-tar', filePath, targetDir);
  } else {
    toast(t('Журналы сохранены: {0}', filename));
  }
}
async function clearLogs(){
  if(!await mdConfirm(t('Очистить журналы?'), t('service.log, nfqws2.log, отладочный и журнал автообучения будут обнулены.'),
    {ok: t('Очистить'), danger: true})) return;
  if(!await runAction(['clear-logs'], 'Не удалось очистить журналы', {okMsg: 'Журналы очищены'})) return;
  loadLog();
}
