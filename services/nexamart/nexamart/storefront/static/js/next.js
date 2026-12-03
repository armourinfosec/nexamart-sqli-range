// NexaMart Next (beta): a small client for the GraphQL API at /graphql.
(function () {
  "use strict";
  function gql(query, variables) {
    return fetch("/graphql", {method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify({query: query, variables: variables || {}})})
      .then(function (r) { return r.json(); });
  }
  function gqlGet(query, variables) {  // cacheable public queries go over GET
    var url = "/graphql?query=" + encodeURIComponent(query) + "&variables=" + encodeURIComponent(JSON.stringify(variables || {}));
    return fetch(url, {credentials: "same-origin"}).then(function (r) { return r.json(); });
  }
  function money(v) { return v == null ? "" : "$" + Number(v).toFixed(2); }
  function list(el, rows, fmt) {
    el.classList.remove("muted");
    el.textContent = "";
    if (!rows || !rows.length) { el.textContent = "Nothing to show."; el.classList.add("muted"); return; }
    rows.forEach(function (r) { var d = document.createElement("div"); d.className = "match"; d.textContent = fmt(r); el.appendChild(d); });
  }
  function $(id) { return document.getElementById(id); }

  var deals = $("deals"), tag = $("deal-tag");
  function loadDeals() {
    gqlGet("query Deals($tag: String!) { deals(tag: $tag) { sku name price } }", {tag: tag.value}).then(function (res) {
      list(deals, res.data && res.data.deals, function (d) { return d.name + " · " + money(d.price); });
    });
  }
  if (deals && tag) { tag.addEventListener("change", loadDeals); loadDeals(); }

  var search = $("search");
  if (search) search.addEventListener("submit", function (e) {
    e.preventDefault();
    var f = {};
    if (search.brand.value) f.brand = search.brand.value;
    if (search.maxPrice.value) f.maxPrice = Number(search.maxPrice.value);
    gql("query Search($filter: JSON!) { productSearch(filter: $filter) { sku name price } }", {filter: f}).then(function (res) {
      list($("results"), res.data && res.data.productSearch, function (p) { return p.name + " · " + money(p.price); });
    });
  });

  var cat = $("browse-cat"), brand = $("browse-brand");
  function browse() {
    var b = brand.value || null;
    gql("query Browse($slug: String!, $brand: String) { category(slug: $slug) { name products(brand: $brand) { sku name brand price } } }",
        {slug: cat.value, brand: b}).then(function (res) {
      var c = res.data && res.data.category;
      list($("browse"), c && c.products, function (p) { return p.brand + " · " + p.name + " · " + money(p.price); });
    });
  }
  if (cat && brand) { cat.addEventListener("change", browse); brand.addEventListener("change", browse); browse(); }

  if ($("orders")) {
    gql("{ me { orders { orderNumber status placedAt total } deliveries { orderNumber city status } } }").then(function (res) {
      var me = res.data && res.data.me;
      list($("orders"), me && me.orders.slice(0, 5), function (o) { return o.orderNumber + " · " + o.status + " · " + money(o.total); });
      list($("deliveries"), me && me.deliveries.slice(0, 5), function (d) { return d.orderNumber + " · " + d.city + " · " + d.status; });
    });
  }
  var profile = $("profile");
  if (profile) profile.addEventListener("submit", function (e) {
    e.preventDefault();
    gql("mutation Save($input: ProfileInput!) { updateProfile(input: $input) { firstName lastName } }",
        {input: {firstName: profile.firstName.value, lastName: profile.lastName.value}}).then(function (res) {
      $("profile-msg").textContent = res.errors ? res.errors[0].message : "Saved.";
    });
  });

  var signup = $("signup-check");
  if (signup) signup.addEventListener("submit", function (e) {
    e.preventDefault();
    gql("query Check($u: String!) { usernameAvailable(username: $u) }", {u: signup.username.value}).then(function (res) {
      var msg = $("signup-msg");
      if (res.errors) { msg.textContent = res.errors[0].message; return; }
      msg.textContent = res.data.usernameAvailable ? "That username is free." : "That username is taken.";
    });
  });

  var explorer = $("explorer");
  if (explorer) explorer.addEventListener("submit", function (e) {
    e.preventDefault();
    var vars = {};
    try { vars = JSON.parse(explorer.variables.value || "{}"); } catch (err) { $("explorer-out").textContent = "Variables are not JSON."; return; }
    gql(explorer.query.value, vars).then(function (res) { $("explorer-out").textContent = JSON.stringify(res, null, 2); });
  });
})();
