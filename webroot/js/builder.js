/* Create a named, independent strategy. Only the name and host lists are free text. */
const BUILDER_DOMAINS = [
  '',
  'youtube.com, youtu.be, googlevideo.com, ytimg.com',
  'discord.com, discord.gg, discordapp.com, discordapp.net, discord.media',
  'instagram.com, cdninstagram.com, x.com, twitter.com, twimg.com'
];
const BUILDER_FLAGS = ['enabled','seq','sum','md5','ack','repeat','quic'];
let builder = null;
function builderProfile(domains, index){
  return {domains, enabled:index === 0, method:'split', pos:'2,midsld', ttl:'auto',
    seq:false, sum:false, md5:false, ack:false, repeat:true, quic:true};
}
function builderPositions(method){
  // nfqws2 numbers bytes from 1. Position 1 itself cannot split a packet.
  if(method === 'host') return [];
  if(method === 'overlap') return ['midsld','sniext+1'];
  const single = ['midsld','2','3','sniext+1'];
  return method === 'fakedsplit' ? single : ['2,midsld', ...single];
}
function builderHosts(text){
  const names = [...new Set(text.toLowerCase().split(/[,\s]+/).filter(Boolean))];
  if(!names.length || text.length > 512 || names.some(host =>
    host.length > 253 || !host.includes('.') ||
    host.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))){
    throw new Error(t('Укажите домены без протокола, путей и портов'));
  }
  return names;
}
function builderTcp(p, target){
  const flags = [p.ttl === 'auto' ? 'ip_autottl=-2,3-20:ip6_autottl=-2,3-20' : 'ip_ttl=' + p.ttl + ':ip6_ttl=' + p.ttl,
    p.seq && 'tcp_seq=-10000', p.sum && 'badsum', p.md5 && 'tcp_md5:tcp_nop_del',
    p.ack && 'tcp_ack=-66000', p.repeat && 'repeats=6'].filter(Boolean).join(':');
  function steps(tls){
    const pos = !tls && p.pos === 'sniext+1' ? 'midsld' : p.pos;
    switch(p.method){
      case 'host': return 'hostfakesplit:midhost=midsld:' + flags;
      case 'overlap': return 'multidisorder:pos=' + pos + ':seqovl=2';
      case 'fakedsplit': return 'fakedsplit:pos=' + pos + ':' + flags;
      default: return 'fake:blob=fake_default_' + (tls ? 'tls' : 'http') + ':' + flags +
        ' --lua-desync=' + (p.method === 'split' ? 'multisplit' : 'multidisorder') + ':pos=' + pos;
    }
  }
  return '--filter-tcp=80,443 --filter-l7=http,tls' + target +
    '\n  --payload=tls_client_hello --lua-desync=' + steps(true) +
    '\n  --payload=http_req --lua-desync=' + steps(false);
}
function builderQuic(p, target){
  return p.quic ? '--filter-udp=443 --filter-l7=quic' + target +
    '\n  --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=8' : '';
}
function buildStrategyText(profiles){
  const main = profiles[0], sites = [], taken = new Set();
  for(const p of profiles.slice(1)){
    if(!p.enabled) continue;
    const hosts = builderHosts(p.domains);
    for(const host of hosts){
      if(taken.has(host)) throw new Error(t('Домен {0} указан в двух профилях', host));
      taken.add(host);
    }
    sites.push({p, target:' --hostlist-domains=' + hosts.join(',')});
  }
  if(!main.enabled && !sites.length) throw new Error(t('Включите хотя бы один профиль'));
  // _startup_args puts CUSTOM before the last TCP and QUIC profiles. The
  // general profile alone follows the user's list mode and IP set.
  const excluded = taken.size ? ' --hostlist-exclude-domains=' + [...taken].join(',') : '';
  const last = main.enabled ? {p:main, target:excluded} : sites.pop();
  const custom = [];
  for(const {p,target} of sites){
    custom.push(builderTcp(p, target + ' $MODE_ALL'));
    if(p.quic) custom.push(builderQuic(p, target + ' $MODE_ALL'));
  }
  const lines = [
    'IFACE_EXCLUDE="lo tun+ tap+ wg+ awg+ vpn+ warp+ ppp+ ipsec+ tailscale+ ifb+ dummy+"',
    'ISP_INTERFACE=""',
    'NFQWS_BASE_ARGS="--lua-init=@$LUA_DIR/zapret-lib.lua --lua-init=@$LUA_DIR/zapret-antidpi.lua --lua-init=@$LUA_DIR/zapret-auto.lua"',
    'MODE_ALL="--hostlist-exclude=$LISTS_DIR/exclude.list --ipset-exclude=$LISTS_DIR/ipset_exclude.list"',
    'MODE_LIST="' + (main.enabled ? '--hostlist=$LISTS_DIR/user.list ' : '') + '$MODE_ALL"',
    'MODE_AUTO="$MODE_LIST' + (main.enabled ? ' --hostlist-auto=$LISTS_DIR/auto.list --hostlist-auto-debug=$LOG_DIR/auto.log' : '') + '"',
    'NFQWS_EXTRA_ARGS="$MODE_AUTO"',
    'NFQWS_ARGS_IPSET="' + (main.enabled ? '--ipset=$LISTS_DIR/ipset.list --ipset-exclude=$LISTS_DIR/ipset_exclude.list' : '') + '"',
    'NFQWS_ARGS="' + builderTcp(last.p, last.target) + '"',
    'NFQWS_ARGS_QUIC="' + builderQuic(last.p, last.target) + '"',
    'NFQWS_ARGS_UDP=""',
    'NFQWS_ARGS_CUSTOM="' + custom.join('\n  --new\n  ') + '"',
    'TCP_PORTS=80,443',
    'UDP_PORTS=443'
  ];
  return lines.join('\n') + '\n';
}

function builderMessage(text){
  const el = $('builder-message');
  el.textContent = text;
  el.hidden = !text;
}
function builderRead(){
  const p = builder.profiles[builder.index];
  for(const key of BUILDER_FLAGS) p[key] = $('builder-' + key).checked;
  p.domains = $('builder-domains').value;
  p.method = $('builder-method').value;
  p.pos = $('builder-pos').value;
  p.ttl = $('builder-ttl').value;
}
function builderOptions(){
  const method = $('builder-method').value;
  const pos = $('builder-pos'), previous = pos.value;
  const choices = builderPositions(method);
  pos.replaceChildren(...choices.map(v => new Option(v, v)));
  if(choices.includes(previous)) pos.value = previous;
  $('builder-pos-field').hidden = !choices.length;
  $('builder-fakes').hidden = method === 'overlap';
  $('builder-options').hidden = !$('builder-enabled').checked;
}
function builderTab(index){
  if(builder.index >= 0) builderRead();
  builder.index = index;
  const p = builder.profiles[index];
  [...$('builder-tabs').children].forEach((tab,i) => {
    tab.classList.toggle('on', i === index);
    tab.tabIndex = i === index ? 0 : -1;
    tab.setAttribute('aria-selected', String(i === index));
    if(i === index) $('builder-profile').setAttribute('aria-labelledby', tab.id);
  });
  for(const key of BUILDER_FLAGS) $('builder-' + key).checked = p[key];
  $('builder-domains').value = p.domains;
  $('builder-domain-field').hidden = !index;
  $('builder-hint').textContent = index ? t('Для этих доменов настройки профиля важнее общих. Исключения сохраняются.') :
    t('Общий профиль использует ваш режим списков. Отключите его для работы только с указанными доменами.');
  $('builder-method').value = p.method;
  $('builder-ttl').value = p.ttl;
  builderOptions();
  $('builder-pos').value = p.pos;
  builderMessage('');
}
function openStrategyBuilder(){
  builder = {profiles:BUILDER_DOMAINS.map(builderProfile), index:-1, draft:null};
  let suffix = 1;
  while(findStrategy('my-' + suffix)) suffix++;
  $('builder-name').value = 'my-' + suffix;
  $('builder-method').onchange = $('builder-enabled').onchange = builderOptions;
  $('builder-form').oninput = () => builderMessage('');
  builderTab(0);
  builderView(false);
  openSheet('builder-sheet');
}
function builderView(review){
  $('builder-form').hidden = review;
  $('builder-review').hidden = !review;
  $('builder-back').textContent = review ? t('Назад') : t('Отмена');
  $('builder-save').hidden = !review;
  $('builder-back').disabled = false;
  $('builder-save').disabled = $('builder-next').disabled = review;
  $('builder-next').textContent = review ? t('Применить') : t('Проверить');
  $('builder-body').scrollTop = 0;
  builderMessage('');
}
function builderBack(){
  if(!builder.draft){ closeSheet(); return; }
  builder.draft = null;
  builderView(false);
}
async function reviewBuiltStrategy(){
  if(builder.draft) return saveBuiltStrategy(true);
  builderRead();
  const name = $('builder-name').value.trim();
  if(!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(name) || name === 'default'){
    $('builder-name').focus();
    builderMessage(t('Имя до 48 знаков. Используйте латиницу, цифры, дефис или подчёркивание. Начните с буквы или цифры.'));
    return;
  }
  let text;
  try { text = buildStrategyText(builder.profiles); }
  catch(e){ builderMessage(e.message); return; }
  const draft = builder.draft = {name, data:b64(text)};
  builderView(true);
  $('builder-file').textContent = name + '.conf';
  $('builder-apply-hint').textContent = S.running ?
    t('При применении служба перезапустится. WebView проверит YouTube, Discord, Instagram и X.') :
    t('Стратегия начнёт работать при следующем запуске службы.');
  $('builder-preview').textContent = text;
  builderMessage(t('Проверяем конфигурацию…'));
  const r = await ctlx(['strategy-lint-b64', name, draft.data], 20000);
  if(openSheetId !== 'builder-sheet' || builder.draft !== draft) return;
  if(r.code){ builderMessage(errText(r, 'Ошибка проверки')); return; }
  draft.valid = true;
  $('builder-save').disabled = $('builder-next').disabled = false;
  builderMessage(r.out.trim() || t('Проверка пройдена. При применении стратегия сохранится в пользовательских.'));
}
async function saveBuiltStrategy(apply){
  const draft = builder.draft;
  if(!draft || !draft.valid || draft.saving) return;
  draft.saving = true;
  $('builder-back').disabled = $('builder-save').disabled = $('builder-next').disabled = true;
  const r = await withBusy(['strategy-create-b64', draft.name, draft.data], 20000);
  if(!r.code) await loadStrategies();
  if(openSheetId !== 'builder-sheet' || builder.draft !== draft) return;
  $('builder-back').disabled = $('builder-save').disabled = $('builder-next').disabled = false;
  draft.saving = false;
  if(r.code){ builderMessage(errText(r, 'Не удалось сохранить')); return; }
  closeSheet();
  if(apply) await applyStrategy(draft.name);
  else toast(t('Стратегия «{0}» сохранена', draft.name), {label:t('Применить'), fn:() => applyStrategy(draft.name)});
}
