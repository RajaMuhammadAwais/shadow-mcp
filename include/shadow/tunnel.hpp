#pragma once

namespace shadow::detail {

// Relay bytes in both directions until both peers close their write sides or
// a timeout/error occurs. A FIN in one direction does not discard the reverse
// direction. Timeout parameters are exposed internally to keep tests fast.
void relay_bidirectional(int client, int upstream,
                         int idle_timeout_ms = 300000,
                         int write_timeout_ms = 30000);

}  // namespace shadow::detail
