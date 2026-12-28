// Same-origin script for the B02 worker-registration probe in
// tests/contract-origin.spec.ts. A strict contract-origin CSP sets
// worker-src 'none', so constructing a Worker or registering a service worker
// against this URL must fail before the script runs.
self.onmessage = function (event) {
  self.postMessage(event.data);
};
