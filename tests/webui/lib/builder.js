'use strict';

const {sect, truthy, eq} = require('./assert');

module.exports = async function testBuilder(browser, index, stub){
  sect('strategy builder and post-apply checks');
  const ctx = await browser.newContext({
    viewport:{width:360,height:800}, isMobile:true, hasTouch:true, reducedMotion:'reduce'
  });
  const errors = [];
  try {
    await ctx.addInitScript(stub);
    await ctx.addInitScript(() => localStorage.setItem('m3_no_animations','true'));
    const page = await ctx.newPage();
    page.on('pageerror', e => errors.push(e.message));
    page.setDefaultTimeout(5000);
    await page.goto(index, {waitUntil:'load'});
    await page.waitForFunction(() => S.running && currentStrategy === 'alt13');
    await page.evaluate(() => openStrategySheet());
    await page.locator('[onclick="openStrategyBuilder()"]').click();
    for(const width of [360,400,467]){
      await page.setViewportSize({width,height:800});
      for(const lang of ['ru','en']){
        const fits = await page.evaluate(lang => {
          LANG = lang;
          translateStatic();
          builderTab(1);
          $('builder-enabled').click();
          if(!$('builder-enabled').checked) $('builder-enabled').click();
          const sheet = $('builder-sheet'), body = $('builder-body');
          const tabFits = [...$('builder-tabs').children].every(tab =>
            tab.scrollWidth <= tab.clientWidth + 1 && tab.offsetHeight >= 48);
          return tabFits && body.scrollWidth <= body.clientWidth + 1 &&
            sheet.getBoundingClientRect().bottom <= innerHeight + 1 &&
            $('builder-next').getBoundingClientRect().bottom <= innerHeight;
        },lang);
        truthy(fits, 'builder fits ' + width + ' px ' + lang);
      }
    }
    await page.evaluate(() => { LANG = 'ru'; translateStatic(); });
    await page.fill('#builder-name','my-test');
    await page.fill('#builder-domains','YouTube.COM, youtu.be, youtube.com');
    await page.selectOption('#builder-method','host');
    await page.selectOption('#builder-ttl','5');
    await page.uncheck('#builder-quic');
    await page.click('#builder-main');
    await page.click('#builder-yt');
    eq('host',await page.inputValue('#builder-method'),'tab switch retains method');
    truthy(!await page.isChecked('#builder-quic'),'each tab owns its QUIC setting');
    await page.click('#builder-next');
    await page.waitForFunction(() => !$('builder-save').disabled);
    truthy(await page.evaluate(() => {
      const el = $('builder-message');
      return el.clientHeight > 0 && el.scrollHeight <= el.clientHeight;
    }), 'the preview leaves the complete validation message visible');
    const text = await page.textContent('#builder-preview');
    truthy(text.includes('NFQWS_ARGS_CUSTOM="--filter-tcp=80,443') &&
      text.includes('--hostlist-domains=youtube.com,youtu.be $MODE_ALL') &&
      text.includes('hostfakesplit:midhost=midsld:ip_ttl=5:ip6_ttl=5'),
      'preview renders the normalized scoped profile with its TTL');
    truthy(text.includes('--hostlist-exclude-domains=youtube.com,youtu.be') &&
      !text.includes('--filter-l7=quic --hostlist-domains=youtube.com'),
      'general QUIC does not cover a profile with QUIC disabled');
    await page.click('#builder-save');
    await page.waitForFunction(() => !openSheetId);
    truthy(await page.evaluate(text => __calls.some(c => c.includes('strategy-create-b64') &&
      c.includes(b64(text))) && !__calls.some(c => c.includes('set-strategy')), text),
      'save sends the reviewed bytes without applying them');

    const validation = await page.evaluate(async () => {
      openStrategyBuilder();
      const n = __calls.length;
      $('builder-name').value = '../bad';
      await reviewBuiltStrategy();
      $('builder-name').value = 'demo';
      $('builder-enabled').click();
      await reviewBuiltStrategy();
      const empty = $('builder-message').textContent;
      builderTab(2);
      $('builder-enabled').click();
      $('builder-domains').value = 'domain.test";BAD=1';
      await reviewBuiltStrategy();
      const rejected = __calls.length === n && !builder.draft;
      $('builder-domains').value = 'discord.com';
      const original = ctlx;
      ctlx = async () => ({code:1,err:'lint failed',out:''});
      await reviewBuiltStrategy();
      const blocked = $('builder-save').disabled && $('builder-message').textContent === 'lint failed';
      ctlx = original;
      closeSheet();
      return {empty,rejected,blocked};
    });
    truthy(validation.empty && validation.rejected, 'unsafe name, empty strategy and malformed host never reach ctl');
    truthy(validation.blocked,'failed lint blocks publishing');
    const checks = await page.evaluate(async () => {
      const methods = [...$('builder-method').options].map(option => option.value);
      const profiles = BUILDER_DOMAINS.map(builderProfile);
      profiles[0].enabled = false;
      profiles[1].enabled = true;
      profiles[1].domains = 'example.org';
      const configs = methods.map(method => {
        Object.assign(profiles[1], {method, pos:builderPositions(method)[0], sum:true, md5:true});
        return buildStrategyText(profiles);
      });
      openStrategyBuilder();
      const saved = ctlx;
      let release;
      ctlx = () => new Promise(resolve => { release = resolve; });
      const late = reviewBuiltStrategy();
      builderBack();
      release({code:0,out:'old result'});
      await late;
      ctlx = saved;
      closeSheet();
      return {stale:!builder.draft && $('builder-review').hidden && !$('builder-message').textContent,
        scoped:configs.length === 5 && configs.every(text => text.includes('--hostlist-domains=example.org') &&
          !text.includes('user.list') && !text.includes('undefined')),
        md5Safe:configs.every((text, i) => i === 3 ? !text.includes('tcp_md5') : text.includes('tcp_md5:tcp_nop_del')),
        overlap:configs[3].includes('seqovl=2') && !configs[3].includes('badsum')};
    });
    truthy(checks.stale, 'back discards pending lint results');
    truthy(checks.scoped && checks.md5Safe && checks.overlap, 'all methods support domain-only mode without corrupting real segments or exhausting TCP options');
    const flow = await page.evaluate(async () => {
      const requests = [];
      const realCtl = ctlx, realRead = ctl, realFetch = probeFetch, realTimer = window.setTimeout;
      let fail = false, report;
      const commands = [];
      ctlx = async a => { commands.push(a[0]); return {code:fail ? 1 : 0,out:'',err:''}; };
      ctl = async (a, ...args) => a[0] === 'json-status' ?
        (report ?? JSON.stringify({...S, strategy:currentStrategy})) : realRead(a, ...args);
      probeFetch = (url,signal) => new Promise(resolve => requests.push({url,signal,resolve}));
      try {
        S.running = false;
        await applyStrategy('offline');
        S.running = true;
        fail = true;
        await applyStrategy('failed');
        const quiet = !requests.length;
        fail = false;
        report = '';
        await applyStrategy('unconfirmed');
        report = JSON.stringify({...S, strategy:'rollback'});
        await applyStrategy('rolled-back');
        const confirmedOnly = !requests.length && $('strategy-check').hidden;
        requests.length = 0;
        report = undefined;
        openStrategyBuilder();
        await reviewBuiltStrategy();
        await saveBuiltStrategy(true);
        const first = requests.slice();
        const started = commands.slice(-4).join(',') === 'strategy-lint-b64,strategy-create-b64,list-strategies,set-strategy';
        await applyStrategy('newer');
        const next = requests.slice(4);
        for(const r of first) r.resolve({ok:true,ms:1234});
        for(const [i,r] of next.entries()) r.resolve({ok:i !== 1,ms:34});
        await Promise.resolve();
        const result = $('strategy-check-sites').textContent;
        const outcomes = document.querySelectorAll('#strategy-check-sites .ok').length === 3 &&
          document.querySelectorAll('#strategy-check-sites .bad').length === 1;
        await applyStrategy('cancelled');
        $('strategy-check-cancel').click();
        const cancelled = requests.slice(8);
        for(const r of cancelled) r.resolve({ok:true,ms:77});
        await Promise.resolve();
        const stopped = cancelled.length === 4 && cancelled.every(r => r.signal.aborted) &&
          $('strategy-check').hidden && !$('strategy-check-sites').textContent;
        let timeout;
        window.setTimeout = (fn, ms, ...args) => {
          if(ms !== 6000) return realTimer(fn, ms, ...args);
          timeout = fn;
          return 0;
        };
        await applyStrategy('slow');
        const slow = requests.slice(12);
        slow[0].resolve({ok:true,ms:17});
        await Promise.resolve();
        timeout();
        for(const r of slow) r.resolve({ok:true,ms:888});
        await Promise.resolve();
        const timedOut = document.querySelectorAll('#strategy-check-sites .warn').length === 3 &&
          $('strategy-check-sites').textContent.includes('17') && !$('strategy-check-sites').textContent.includes('888') &&
          slow.every(r => r.signal.aborted);
        await applyStrategy('before-stop');
        const active = requests.slice(16);
        S.running = false;
        renderStatus();
        const cleared = active.length === 4 && active.every(r => r.signal.aborted) &&
          !strategyCheck && $('strategy-check').hidden && !$('strategy-check-sites').textContent;
        return {quiet, confirmedOnly, started, first:first.length, next:next.length, outcomes, timedOut, cleared,
          cancelled:stopped,
          fresh:first.every(r => r.signal.aborted) && !result.includes('1234') && result.includes('34') &&
            ['YouTube','Discord','Instagram','X'].every(s => result.includes(s))};
      } finally {
        ctlx = realCtl; ctl = realRead; probeFetch = realFetch;
        window.setTimeout = realTimer;
        cancelStrategyCheck();
      }
    });
    truthy(flow.quiet,'no external checks for stopped service or failed apply');
    truthy(flow.confirmedOnly,'no external checks when status is missing or reports a rollback');
    truthy(flow.started && flow.first === 4 && flow.next === 4,'save and apply launches exactly four asynchronous checks');
    truthy(flow.fresh && flow.outcomes,'superseded probes cannot overwrite the latest responses and errors');
    truthy(flow.cancelled,'cancel aborts all requests and ignores late results');
    truthy(flow.timedOut,'timeout preserves completed replies and ignores late arrivals');
    truthy(flow.cleared,'a stopped service aborts and clears all pending checks');
    eq('',errors.join('\n'),'no builder page errors');
  } finally {
    await ctx.close();
  }
};
