/* nfqws2 WebUI - startup. Last script, so every other file is already loaded. */
currentMode = store.get('m3_mode') || 'auto';
const savedSeed = (store.get('m3_seed') || '').toLowerCase();
const hasSavedSeed = /^#[0-9a-f]{6}$/.test(savedSeed);
currentSeed = hasSavedSeed ? savedSeed : systemSeed();
applyTheme();
const ksuColorsLink = document.getElementById('ksu-colors');
if(ksuColorsLink && !hasSavedSeed){
  ksuColorsLink.addEventListener('load', () => {
    const next = systemSeed();
    if(next !== currentSeed && !store.get('m3_seed')){ currentSeed = next; applyTheme(); }
  });
}
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if(currentMode === 'auto') applyTheme(); });
translateStatic();
renderNavBar('control');
renderAppBar('control', false);
renderLogChips();
renderParams({});
(async () => {
  await detectSpawn();
  await stat();
  initStrategySelector(true);
  checkWhatsNew();
})();
