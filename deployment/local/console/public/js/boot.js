// Runs before first paint (plain blocking script in <head>, no inline code so the
// Content-Security-Policy can stay strict). Resolves the saved theme choice.
(function () {
  var choice = 'system';
  try { choice = localStorage.getItem('aerish-theme') || 'system'; } catch (e) { /* storage blocked */ }
  var dark = choice === 'dark' || (choice !== 'light' && window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme-choice', choice);
  // The folded menu too, or every page would start wide and jump.
  var side = 'open';
  try { side = localStorage.getItem('aerish-side') === 'rail' ? 'rail' : 'open'; } catch (e) { /* storage blocked */ }
  document.documentElement.setAttribute('data-side', side);
}());
