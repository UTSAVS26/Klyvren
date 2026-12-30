/* Klyvren site script. No libraries, no network calls except the local search index. */
(function () {
  'use strict';

  var root = document.documentElement;
  var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var rootPath = (document.querySelector('meta[name="root"]') || {}).content || './';

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined) { node.textContent = text; }
    return node;
  }

  function store(key, value) {
    try { if (value === undefined) { return localStorage.getItem(key); } localStorage.setItem(key, value); } catch (err) { return null; }
    return value;
  }

  /* ---------- theme ---------- */
  function setTheme(name) {
    root.setAttribute('data-theme', name);
    store('klyvren-theme', name);
    document.querySelectorAll('[data-theme-set]').forEach(function (button) {
      button.setAttribute('aria-pressed', String(button.getAttribute('data-theme-set') === name));
    });
  }
  document.querySelectorAll('[data-theme-set]').forEach(function (button) {
    button.addEventListener('click', function () { setTheme(button.getAttribute('data-theme-set')); });
  });
  setTheme(root.getAttribute('data-theme') || 'dark');

  /* ---------- torch: a light and a dotted grid that follow the pointer ---------- */
  var torch = document.querySelector('.torch');
  if (torch) {
    var target = { x: window.innerWidth * 0.6, y: 260 };
    var shown = { x: target.x, y: target.y };
    var frame = 0;
    var paint = function () {
      torch.style.setProperty('--mx', shown.x + 'px');
      torch.style.setProperty('--my', shown.y + 'px');
    };
    var ease = function () {
      frame = 0;
      var dx = target.x - shown.x;
      var dy = target.y - shown.y;
      if (reduced || (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5)) { shown.x = target.x; shown.y = target.y; paint(); return; }
      shown.x += dx * 0.14; shown.y += dy * 0.14;
      paint();
      frame = requestAnimationFrame(ease);
    };
    paint();
    document.addEventListener('mousemove', function (event) {
      target.x = event.pageX; target.y = event.pageY;
      torch.style.setProperty('--on', '1');
      if (!frame) { frame = requestAnimationFrame(ease); }
    }, { passive: true });
    document.addEventListener('mouseleave', function () { torch.style.setProperty('--on', '0.35'); });
  }

  /* ---------- card glow follows the pointer ---------- */
  document.addEventListener('mousemove', function (event) {
    var card = event.target.closest && event.target.closest('.glow');
    if (!card) { return; }
    var box = card.getBoundingClientRect();
    card.style.setProperty('--cx', (event.clientX - box.left) + 'px');
    card.style.setProperty('--cy', (event.clientY - box.top) + 'px');
  }, { passive: true });

  /* ---------- copy buttons ---------- */
  function copyText(text, button) {
    var label = button.getAttribute('data-label') || button.textContent;
    button.setAttribute('data-label', label);
    var finish = function (ok) {
      button.textContent = ok ? 'Copied \u2713' : 'Press Ctrl C';
      button.classList.toggle('done', ok);
      setTimeout(function () { button.textContent = label; button.classList.remove('done'); }, 1800);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { finish(true); }, function () { finish(false); });
    } else { finish(false); }
  }
  document.querySelectorAll('.copy[data-copy]').forEach(function (button) {
    button.addEventListener('click', function () { copyText(button.getAttribute('data-copy'), button); });
  });

  /* ---------- code tabs: one choice for the whole site ---------- */
  var names = { cli: 'Command line', python: 'Python', rust: 'Rust' };
  function chooseLanguage(lang) {
    document.querySelectorAll('.tabset').forEach(function (set) {
      set.querySelectorAll('[role="tab"]').forEach(function (tab) {
        tab.setAttribute('aria-selected', String(tab.getAttribute('data-lang') === lang));
      });
      set.querySelectorAll('[role="tabpanel"]').forEach(function (panel) {
        panel.hidden = panel.getAttribute('data-lang') !== lang;
      });
    });
    var label = document.getElementById('lang-label');
    if (label) { label.textContent = names[lang] || lang; }
    store('klyvren-lang', lang);
  }
  if (document.querySelector('.tabset')) {
    document.querySelectorAll('.tabset [role="tab"]').forEach(function (tab) {
      tab.addEventListener('click', function () { chooseLanguage(tab.getAttribute('data-lang')); });
    });
    chooseLanguage(store('klyvren-lang') || 'cli');
  }

  /* ---------- install box: the command is typed letter by letter ---------- */
  var install = document.getElementById('install');
  if (install) {
    var commands = { pip: install.getAttribute('data-pip'), cargo: install.getAttribute('data-cargo') };
    var typed = document.getElementById('install-text');
    var installCopy = document.getElementById('install-copy');
    var timer = 0;
    var typeInto = function (name) {
      clearInterval(timer);
      var text = commands[name];
      installCopy.setAttribute('data-copy', text);
      install.querySelectorAll('[role="tab"]').forEach(function (tab) {
        tab.setAttribute('aria-selected', String(tab.getAttribute('data-name') === name));
      });
      if (reduced) { typed.textContent = text; return; }
      var count = 0;
      typed.textContent = '';
      timer = setInterval(function () {
        count++;
        typed.textContent = text.slice(0, count);
        if (count >= text.length) { clearInterval(timer); }
      }, 55);
    };
    install.querySelectorAll('[role="tab"]').forEach(function (tab) {
      tab.addEventListener('click', function () { typeInto(tab.getAttribute('data-name')); });
    });
    typeInto('pip');
  }

  /* ---------- the sealing illustration (not the real program) ---------- */
  var tryit = document.getElementById('tryit');
  if (tryit) {
    var input = document.getElementById('secret');
    var view = document.getElementById('tryit-view');
    var actions = document.getElementById('tryit-actions');
    var state = { phase: 'plain', tick: 0, flip: 13 };
    var interval = 0;
    var glyphs = 'abcdefghijklmnopqrstuvwxyz0123456789#%&*+=?';

    var bytesFor = function (text) {
      var seed = 2166136261;
      for (var i = 0; i < text.length; i++) { seed = Math.imul(seed ^ text.charCodeAt(i), 16777619) >>> 0; }
      var out = [0x4b, 0x4c, 0x56, 0x31, 0x01, 0x01, 0x01, 0x00];
      for (var j = 8; j < 48; j++) {
        seed = (seed + 0x6D2B79F5) >>> 0;
        var t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        out.push(((t ^ (t >>> 14)) >>> 0) & 255);
      }
      return out;
    };
    var hex = function (n) { return (n < 16 ? '0' : '') + n.toString(16); };
    var secretText = function () { return input.value.length ? input.value : 'DATABASE_URL=postgres://app@db/prod'; };

    var run = function (next, frames) {
      clearInterval(interval);
      if (reduced) { state.phase = next; state.tick = 0; draw(); return; }
      var n = 0;
      interval = setInterval(function () {
        n++;
        if (n >= frames) { clearInterval(interval); state.phase = next; state.tick = 0; }
        else { state.tick = n; }
        draw();
      }, 55);
    };
    var go = {
      seal: function () { state.phase = 'sealing'; state.tick = 0; run('sealed', 16); },
      open: function () {
        if (state.phase === 'tampered') { state.phase = 'checking'; run('failed', 9); }
        else { state.phase = 'opening'; run('opened', 14); }
      },
      tamper: function () { state.phase = 'tampered'; draw(); },
      undo: function () { state.phase = 'sealed'; draw(); },
      again: function () { clearInterval(interval); state.phase = 'plain'; state.tick = 0; draw(); }
    };

    var draw = function () {
      var phase = state.phase;
      var text = secretText();
      var real = bytesFor(text);
      var progress = Math.min(1, state.tick / 14);
      view.textContent = '';
      input.disabled = phase !== 'plain';

      if (phase === 'plain' || phase === 'opening' || phase === 'opened') {
        var shownText = text;
        var heading = 'Readable text';
        if (phase === 'opening') {
          shownText = text.split('').map(function (c, i) { return i < progress * text.length ? c : glyphs.charAt(Math.floor(Math.random() * glyphs.length)); }).join('');
          heading = 'Opening with the key';
        } else if (phase === 'opened') { heading = 'Opened: the same text'; }
        view.appendChild(el('div', 'head', heading));
        view.appendChild(el('div', 'plain', shownText));
      } else {
        var changed = phase === 'tampered' || phase === 'checking' || phase === 'failed';
        var headings = { sealing: 'Sealing...', checking: 'Checking...', failed: 'One byte changed', tampered: 'One byte changed', sealed: 'Sealed: unreadable without the key' };
        view.appendChild(el('div', 'head', headings[phase]));
        var dump = el('div', 'hex');
        for (var r = 0; r < 6; r++) {
          var line = el('div');
          line.appendChild(el('span', 'o', ('0000000' + (r * 8).toString(16)).slice(-8) + ':  '));
          var ascii = '';
          for (var c = 0; c < 8; c++) {
            var index = r * 8 + c;
            var value = real[index];
            if (phase === 'sealing' && index >= (state.tick / 16) * real.length) { value = Math.floor(Math.random() * 256); }
            var flipped = changed && index === state.flip;
            if (flipped) { value = value ^ 1; }
            line.appendChild(el('span', flipped ? 'hot' : (index < 8 ? 'h' : ''), hex(value) + (c === 7 ? '' : ' ')));
            ascii += (value >= 32 && value < 127) ? String.fromCharCode(value) : '.';
          }
          line.appendChild(el('span', 'a', '  ' + ascii));
          dump.appendChild(line);
        }
        view.appendChild(dump);
        if (phase === 'failed') { view.appendChild(el('div', 'err', 'klyvren: operation failed')); }
      }

      var buttons = {
        plain: [['Seal it', 'seal', true]],
        sealing: [['Sealing...', null, true]],
        sealed: [['Open it', 'open', true], ['Change one byte', 'tamper', false]],
        tampered: [['Open it', 'open', true], ['Undo', 'undo', false]],
        checking: [['Checking...', null, true]],
        opening: [['Opening...', null, true]],
        opened: [['Start again', 'again', true]],
        failed: [['Start again', 'again', true]]
      }[phase];
      var notes = { plain: 'Type anything, then seal it.', sealed: 'Unreadable bytes. Now try to cheat.', tampered: 'The red byte was flipped.', opened: 'Same key, same text back.', failed: 'Refused. No clue what went wrong.' };
      actions.textContent = '';
      buttons.forEach(function (spec) {
        var button = el('button', spec[2] ? 'primary' : '', spec[0]);
        button.type = 'button';
        if (spec[1]) { button.addEventListener('click', go[spec[1]]); } else { button.disabled = true; }
        actions.appendChild(button);
      });
      actions.appendChild(el('span', 'note', notes[phase] || ' '));
    };
    input.addEventListener('input', draw);
    draw();
  }

  /* ---------- search ---------- */
  var sheet = document.getElementById('sheet');
  if (sheet) {
    var field = sheet.querySelector('input');
    var list = sheet.querySelector('ul');
    var index = null;
    var load = function () {
      if (index) { return Promise.resolve(index); }
      return fetch(rootPath + 'search.json').then(function (answer) { return answer.json(); }).then(function (data) { index = data; return data; });
    };
    var render = function () {
      var words = field.value.toLowerCase().split(/\s+/).filter(Boolean);
      list.textContent = '';
      var found = (index || []).map(function (entry) {
        var haystack = (entry.title + ' ' + entry.heading + ' ' + entry.text).toLowerCase();
        var score = 0;
        for (var i = 0; i < words.length; i++) {
          if (haystack.indexOf(words[i]) < 0) { return null; }
          score += entry.title.toLowerCase().indexOf(words[i]) >= 0 ? 3 : (entry.heading.toLowerCase().indexOf(words[i]) >= 0 ? 2 : 1);
        }
        return { entry: entry, score: score };
      }).filter(Boolean).sort(function (a, b) { return b.score - a.score; }).slice(0, 8);
      if (!words.length) { found = (index || []).slice(0, 8).map(function (entry) { return { entry: entry }; }); }
      if (!found.length) { list.appendChild(el('div', 'none', 'Nothing found.')); return; }
      found.forEach(function (item, position) {
        var li = el('li');
        var link = el('a', position === 0 ? 'on' : '');
        link.href = rootPath + item.entry.url;
        link.appendChild(el('span', '', item.entry.heading ? item.entry.title + ' \u203a ' + item.entry.heading : item.entry.title));
        link.appendChild(el('small', '', item.entry.text.slice(0, 90)));
        li.appendChild(link);
        list.appendChild(li);
      });
    };
    var open = function () { sheet.classList.add('open'); load().then(function () { render(); field.focus(); }); };
    var close = function () { sheet.classList.remove('open'); };
    document.querySelectorAll('[data-search-open]').forEach(function (button) { button.addEventListener('click', open); });
    sheet.addEventListener('click', function (event) { if (event.target === sheet) { close(); } });
    field.addEventListener('input', render);
    field.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { var first = list.querySelector('a'); if (first) { window.location.href = first.href; } }
    });
    document.addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); open(); }
      else if (event.key === 'Escape') { close(); }
    });
  }
  (function () {
    var drawer = document.getElementById('drawer');
    if (!drawer) { return; }
    var openers = document.querySelectorAll('[data-menu-open]');
    var setOpen = function (state) {
      drawer.classList.toggle('open', state);
      drawer.setAttribute('aria-hidden', String(!state));
      document.body.classList.toggle('menu-on', state);
      openers.forEach(function (button) { button.setAttribute('aria-expanded', String(state)); });
    };
    openers.forEach(function (button) { button.addEventListener('click', function () { setOpen(true); }); });
    drawer.querySelector('[data-menu-close]').addEventListener('click', function () { setOpen(false); });
    drawer.addEventListener('click', function (event) { if (event.target.closest('a')) { setOpen(false); } });
    document.addEventListener('keydown', function (event) { if (event.key === 'Escape') { setOpen(false); } });
    window.matchMedia('(min-width: 861px)').addEventListener('change', function (event) { if (event.matches) { setOpen(false); } });
  })();
})();
