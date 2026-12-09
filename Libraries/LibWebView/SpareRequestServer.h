/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/NonnullOwnPtr.h>
#include <AK/NonnullRefPtr.h>
#include <LibCore/File.h>
#include <LibRequests/RequestControlClient.h>
#include <LibWebView/ChildIdentity.h>

namespace WebView {

// A RequestServer launched before the site it serves is known. It has started up as far as it can without knowing that,
// and waits to be assigned to a site.
struct SpareRequestServer {
    NonnullRefPtr<Requests::RequestControlClient> client;
    ChildIdentity identity;
    NonnullOwnPtr<Core::File> assignment;
};

}
