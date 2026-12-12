#pragma once

#include <sys/socket.h>

namespace shadow {

// Returns true only for destination addresses accepted by the proxy's conservative
// public-address policy. The policy is intentionally narrower than routability.
bool is_public_destination(const sockaddr* address);

}  // namespace shadow
