#!/usr/bin/env node

/**
 * @type {any}
 */
require("dotenv").config();
const { createRelay } = require("./relay.js");

const host = process.env.HOST || "localhost";
const port = process.env.PORT || 1122;

const relay = createRelay();
relay.listen(port, host).then(() => {
  console.log(`running at '${host}' on port ${port}`);
  console.log(
    `relay auth: legacy bearer ${process.env.RELAY_ALLOW_LEGACY === "true" ? "enabled (rollout override)" : "disabled"} (RELAY_ALLOW_LEGACY)`
  );
});
