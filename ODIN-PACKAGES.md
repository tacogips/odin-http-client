# Client boundary

`odin/http` owns HTTP framing, TLS policy, socket lifetime and transfer limits.
The Soko caller signs exact target bytes and supplies its own Host header.
Noko owns provider endpoints, credentials, JSON and application errors. No
credentials are required for offline tests. Clients borrow request bytes for
a synchronous call, keep file descriptors open through return, and release
the owned response with `response_destroy`.

The only local source dependency of the shipping package is its guarded
copy of the pinned Odin standard library TLS code. Prepare it from the
consumer's build with `scripts/prepare_tls.py` relative to this repository.
The build should stop on changes to either patched I/O loop. Verification
tools use the Raven git submodule. Run `mise run test:consumer` to inspect
transitive dependencies and native linkage and exercise real HTTP sockets
from an importing package.
