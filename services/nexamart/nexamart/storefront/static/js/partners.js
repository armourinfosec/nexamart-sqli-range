// Partner Hub: the sandbox console of the Partner API (/partners/graphql).
// Feed exports go through persisted queries (version 1): the hashes are in #persisted-queries.
(function () {
  "use strict";
  var PERSISTED = JSON.parse(document.getElementById("persisted-queries").textContent);
  function key() { return document.getElementById("partner-key").textContent.trim(); }
  function persisted(name, variables) {
    return fetch("/partners/graphql", {method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-Partner-Key": key()},
      body: JSON.stringify({operationName: name, variables: variables,
        extensions: {persistedQuery: {version: 1, sha256Hash: PERSISTED[name]}}})})
      .then(function (r) { return r.json(); });
  }
  var form = document.getElementById("feed-form");
  if (form) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      persisted("ScheduleFeedExport", {brand: form.brand.value}).then(function (answer) {
        document.getElementById("feed-out").textContent = JSON.stringify(answer, null, 2);
      });
    });
  }
})();
