// NexaMart storefront behaviour (no dependencies)
(function () {
  function load(el, url) {
    el.innerHTML = '<p class="muted small"><span class="spinner"></span> Loading…</p>';
    fetch(url, { headers: { 'X-Requested-With': 'fetch' }, credentials: 'same-origin' })
      .then(function (r) {
        if (!r.ok) throw new Error(r.status);
        return r.text();
      })
      .then(function (html) { el.innerHTML = html; })
      .catch(function () {
        el.innerHTML = '<p class="muted small">We couldn\'t load this right now. Please try again.</p>';
      });
  }

  // Store availability widget
  var avail = document.querySelector('[data-availability]');
  if (avail) {
    var sel = avail.querySelector('select');
    var out = avail.querySelector('.avail-result');
    avail.querySelector('button').addEventListener('click', function () {
      load(out, avail.getAttribute('data-availability') + '?region=' + encodeURIComponent(sel.value));
    });
  }

  // Review filters
  var reviews = document.querySelector('[data-reviews]');
  if (reviews) {
    var list = reviews.querySelector('.review-list');
    reviews.querySelectorAll('.chip').forEach(function (chip) {
      chip.addEventListener('click', function () {
        reviews.querySelectorAll('.chip').forEach(function (c) { c.classList.remove('on'); });
        chip.classList.add('on');
        var r = chip.getAttribute('data-rating');
        load(list, reviews.getAttribute('data-reviews') + (r ? '?rating=' + r : ''));
      });
    });
  }

  // Compare picker on listing pages
  var compareBtn = document.querySelector('[data-compare]');
  if (compareBtn) {
    var update = function () {
      var ids = Array.prototype.map.call(document.querySelectorAll('.compare-pick input:checked'), function (i) { return i.value; });
      compareBtn.hidden = ids.length < 2;
      compareBtn.href = '/products/compare?ids=' + ids.join(',');
      compareBtn.textContent = 'Compare (' + ids.length + ')';
    };
    document.querySelectorAll('.compare-pick input').forEach(function (i) { i.addEventListener('change', update); });
    update();
  }

  // Sort dropdowns submit their form
  document.querySelectorAll('select[data-autosubmit]').forEach(function (s) {
    s.addEventListener('change', function () { s.form.submit(); });
  });
})();
