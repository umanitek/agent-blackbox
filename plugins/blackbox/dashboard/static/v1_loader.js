/*
 * The page's v1 client, loaded once on first use and kept: the ONE loader for index.html, the agent views
 * (agent_coverage.js, agent_instances.js, agent_profiles.js) and the shield pages (files.html, network.html).
 * A failed load (the engine restarting) is dropped, so the next use loads it again: never a kept rejection.
 *
 * A classic script (served at /v1-loader.js), loaded before the scripts that use it:
 *
 *   window.blackboxV1().then(function (engine) { return engine.agents.list(); });   // engine: v1-client.js's engine()
 */
(function () {
  "use strict";
  var loading = null;
  window.blackboxV1 = function () {
    if (!loading) {
      loading = import("/v1-client.js").then(function (client) { return client.engine(); })
        .catch(function (error) { loading = null; throw error; });   // asked again on the next use
    }
    return loading;
  };
})();
