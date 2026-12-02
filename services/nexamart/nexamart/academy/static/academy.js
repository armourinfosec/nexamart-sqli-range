// SQLi Range academy: catalog filters, live lab status, collaborator refresh, copy buttons. No dependencies.
(function () {
  'use strict';

  // ---- Labs page: filter without a page reload (the form still works as a GET fallback without JavaScript)
  var form = document.getElementById('lab-filters');
  var grid = document.getElementById('lab-grid');
  if (form && grid) {
    var on = form.querySelector('.chip.on');
    var state = {
      category: on ? on.getAttribute('data-category') : '',
      level: form.elements.level.value, status: form.elements.status.value,
      engine: form.elements.engine.value, q: form.elements.q.value
    };
    var empty = document.getElementById('no-labs');
    var draw = function () {
      var q = state.q.trim().toLowerCase();
      var shown = 0;
      grid.querySelectorAll('.lab-card').forEach(function (card) {
        var d = card.dataset;
        var ok = (!state.category || d.category === state.category) && (!state.level || d.level === state.level) &&
          (!state.status || d.status === state.status) && (!state.engine || d.engine === state.engine) &&
          (!q || d.search.indexOf(q) !== -1);
        card.hidden = !ok;
        if (ok) shown += 1;
      });
      if (empty) empty.hidden = shown !== 0;
      var params = new URLSearchParams();
      Object.keys(state).forEach(function (k) { if (state[k]) params.set(k, state[k]); });
      history.replaceState(null, '', params.toString() ? '?' + params.toString() : location.pathname);
    };
    form.addEventListener('submit', function (e) { e.preventDefault(); });
    form.querySelectorAll('.chip').forEach(function (chip) {
      chip.addEventListener('click', function (e) {
        e.preventDefault();
        state.category = chip.getAttribute('data-category');
        form.querySelectorAll('.chip').forEach(function (c) { c.classList.toggle('on', c === chip); });
        draw();
      });
    });
    ['level', 'status', 'engine'].forEach(function (name) {
      form.elements[name].addEventListener('change', function (e) { state[name] = e.target.value; draw(); });
    });
    form.elements.q.addEventListener('input', function (e) { state.q = e.target.value; draw(); });
  }

  // ---- Lab page: as soon as the objective is met, turn the result box and badges green in place (no reload)
  var status = document.getElementById('lab-status');
  var showSolved = function (d) {
    var box = document.createElement('div');
    box.className = 'result ok';
    var strong = document.createElement('strong');
    strong.textContent = 'Solved!';
    box.appendChild(strong);
    box.appendChild(document.createTextNode(' The objective was met in this lab instance.'));
    var log = document.createElement('div');
    log.className = 'log';
    log.style.marginTop = '10px';
    log.textContent = d.solved_at + ' UTC — ' + d.solved_how;
    status.replaceChildren(box, log);
    status.setAttribute('data-solved', '1');
    var badge = document.querySelector('[data-lab-status-badge]');
    if (badge) { badge.className = 'badge b-solved'; badge.textContent = 'Solved'; }
    var on = document.querySelector('[data-lab-solved-on]');
    if (on && d.first_solved_at) { on.textContent = 'Solved ' + d.first_solved_at + ' UTC'; on.hidden = false; }
  };
  if (status && status.getAttribute('data-solved') !== '1') {
    var url = status.getAttribute('data-status-url');
    var poll = function () {
      fetch(url, { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (d) {
        if (d.solved) { showSolved(d); return; }
        setTimeout(poll, 3000);
      }).catch(function () { setTimeout(poll, 6000); });
    };
    setTimeout(poll, 3000);
  }

  // ---- Collaborator page: refresh the log
  var auto = document.querySelector('[data-autorefresh]');
  if (auto) setTimeout(function () { location.reload(); }, parseInt(auto.getAttribute('data-autorefresh'), 10) || 5000);

  // ---- Forms that ask before a destructive action, and selects that submit on change (no inline handlers: CSP)
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
    });
  });
  document.querySelectorAll('select[data-autosubmit]').forEach(function (s) {
    s.addEventListener('change', function () { s.form.submit(); });
  });

  // ---- Copy buttons
  document.querySelectorAll('[data-copy]').forEach(function (el) {
    el.addEventListener('click', function () {
      if (navigator.clipboard) navigator.clipboard.writeText(el.getAttribute('data-copy'));
      el.textContent = 'Copied';
    });
  });
})();
