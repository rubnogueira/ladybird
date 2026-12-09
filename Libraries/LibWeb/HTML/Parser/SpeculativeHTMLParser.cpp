/*
 * Copyright (c) 2026, Aliaksandr Kalenik <kalenik.aliaksandr@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/AnyOf.h>
#include <AK/Assertions.h>
#include <AK/FFIHelpers.h>
#include <LibFetch/Fetch/Infrastructure/HTTP/Requests.h>
#include <LibFetch/Fetch/Infrastructure/HTTP/Responses.h>
#include <LibGC/Heap.h>
#include <LibHTTP/Cache/Utilities.h>
#include <LibURL/URL.h>
#include <LibWeb/CSS/Parser/Parser.h>
#include <LibWeb/DOM/Document.h>
#include <LibWeb/Fetch/Fetching/Fetching.h>
#include <LibWeb/Fetch/Infrastructure/FetchAlgorithms.h>
#include <LibWeb/Fetch/Infrastructure/FetchController.h>
#include <LibWeb/Fetch/Infrastructure/HTTP/Bodies.h>
#include <LibWeb/Fetch/Infrastructure/HTTP/ResponseView.h>
#include <LibWeb/HTML/CORSSettingAttribute.h>
#include <LibWeb/HTML/Parser/HTMLParser.h>
#include <LibWeb/HTML/Parser/RustUtf16View.h>
#include <LibWeb/HTML/PotentialCORSRequest.h>
#include <LibWeb/HTML/PreloadEntry.h>
#include <LibWeb/HTML/Scripting/Environments.h>
#include <LibWeb/HTML/Scripting/Fetching.h>
#include <LibWeb/HTMLTokenizerRustFFI.h>
#include <LibWeb/Loader/ResourceLoader.h>
#include <LibWebCommon/Fetch/Infrastructure/HTTP/Statuses.h>
#include <LibWebCommon/ReferrerPolicy/ReferrerPolicy.h>

namespace Web::HTML {

namespace {

Optional<Fetch::Infrastructure::Request::Destination> destination_from_preload_scanner(RustFfiPreloadScannerDestination destination)
{
    switch (destination) {
    case RustFfiPreloadScannerDestination::None:
        return {};
    case RustFfiPreloadScannerDestination::Font:
        return Fetch::Infrastructure::Request::Destination::Font;
    case RustFfiPreloadScannerDestination::Image:
        return Fetch::Infrastructure::Request::Destination::Image;
    case RustFfiPreloadScannerDestination::Script:
        return Fetch::Infrastructure::Request::Destination::Script;
    case RustFfiPreloadScannerDestination::Style:
        return Fetch::Infrastructure::Request::Destination::Style;
    case RustFfiPreloadScannerDestination::Track:
        return Fetch::Infrastructure::Request::Destination::Track;
    case RustFfiPreloadScannerDestination::AudioWorklet:
        return Fetch::Infrastructure::Request::Destination::AudioWorklet;
    case RustFfiPreloadScannerDestination::JSON:
        return Fetch::Infrastructure::Request::Destination::JSON;
    case RustFfiPreloadScannerDestination::PaintWorklet:
        return Fetch::Infrastructure::Request::Destination::PaintWorklet;
    case RustFfiPreloadScannerDestination::ServiceWorker:
        return Fetch::Infrastructure::Request::Destination::ServiceWorker;
    case RustFfiPreloadScannerDestination::SharedWorker:
        return Fetch::Infrastructure::Request::Destination::SharedWorker;
    case RustFfiPreloadScannerDestination::Worker:
        return Fetch::Infrastructure::Request::Destination::Worker;
    case RustFfiPreloadScannerDestination::Text:
        return Fetch::Infrastructure::Request::Destination::Text;
    }
    VERIFY_NOT_REACHED();
}

CORSSettingAttribute cors_setting_from_preload_scanner(RustFfiPreloadScannerCorsSetting cors_setting)
{
    switch (cors_setting) {
    case RustFfiPreloadScannerCorsSetting::NoCors:
        return CORSSettingAttribute::NoCORS;
    case RustFfiPreloadScannerCorsSetting::Anonymous:
        return CORSSettingAttribute::Anonymous;
    case RustFfiPreloadScannerCorsSetting::UseCredentials:
        return CORSSettingAttribute::UseCredentials;
    }
    VERIFY_NOT_REACHED();
}

void issue_speculative_fetch(DOM::Document& document, URL::URL url, Optional<Fetch::Infrastructure::Request::Destination> destination, CORSSettingAttribute cors_setting)
{
    auto request = create_potential_CORS_request(url, destination, cors_setting);
    request->set_client(document.relevant_settings_object().address());

    // AD-HOC: The spec expects caching rules, which are not yet fully specified, to stop the normal parser from fetching
    //         the same resource again. A response the HTTP cache can't store, or has to revalidate, would be fetched
    //         twice, so offer the speculative fetch's response to the normal parser's fetch the way a preload is,
    //         through the document's map of preloaded resources. That fetch still runs main fetch's checks before using
    //         it. The entry goes into the map once the fetch has started, so a normal parser's fetch that comes while it
    //         is in flight waits for its response rather than fetching the resource a second time.
    auto key = create_a_preload_key(*request);
    GC::Ptr<PreloadEntry> entry;
    if (!document.map_of_preloaded_resources().contains(key)) {
        entry = PreloadEntry::create();
        entry->is_speculative = true;
    }

    Fetch::Infrastructure::FetchAlgorithms::Input fetch_algorithms_input { Fetch::Engine::BodyIntent::ConsumeForCallback };
    fetch_algorithms_input.process_response_consume_body = GC::create_function(GC::Heap::the(), GC::captures(GC::Ref { document }, GC::Weak { document.active_parser() }, entry, key), [](GC::Ref<DOM::Document>& document, GC::Weak<HTMLParser>& parser, GC::Ptr<PreloadEntry>& entry, PreloadKey& key, GC::Ref<Fetch::Infrastructure::ResponseView> response_view, Fetch::Infrastructure::FetchAlgorithms::BodyBytes body_bytes) {
        if (!entry)
            return;

        // A response the normal parser must not use leaves the entry with none, so a fetch waiting for it fetches on
        // its own, and one still to come finds nothing.
        auto give_up = [&] {
            entry->cancel();
            if (auto it = document->map_of_preloaded_resources().find(key); it != document->map_of_preloaded_resources().end() && it->value == entry)
                document->map_of_preloaded_resources().remove(it);
        };

        auto response = response_view->record();
        auto* byte_sequence = body_bytes.get_pointer<Core::ImmutableBytes>();
        if (response->is_network_error() || !byte_sequence)
            return give_up();

        // NB: Only the parser that fetched it may still use the response.
        if (!parser || document->active_parser() != parser.ptr())
            return give_up();

        // NB: The server may have changed a failed or no-store response since, so fetch it again.
        auto internal_response = response->unsafe_response();
        if (!Fetch::Infrastructure::is_ok_status(internal_response->status()))
            return give_up();
        if (auto cache_control = internal_response->header_list()->get("Cache-Control"sv); cache_control.has_value() && HTTP::contains_cache_control_directive(*cache_control, "no-store"sv))
            return give_up();

        // NB: The preload key doesn't hold the request headers a response varies on, and the normal parser's request
        //     may send others (e.g. a script may have set a cookie since). Accept-Encoding doesn't change in between,
        //     and neither does Origin: a request with the same preload key from the same document sends the same one.
        auto vary_field_names = HTTP::vary_field_names(*internal_response->header_list());
        if (!vary_field_names.has_value() || any_of(*vary_field_names, [](auto const& name) { return name != "accept-encoding"sv && name != "origin"sv; }))
            return give_up();

        // NB: Keep the filtered response, which main fetch uses as is. Unfiltered, it would be treated as same-origin.
        auto preloaded_response = response->clone();
        preloaded_response->unsafe_response()->set_body(Fetch::Infrastructure::ResponseBody::from_bytes(*byte_sequence));

        // NB: As a preload does, give the response to the fetch waiting for it, or keep it for the one still to come.
        if (auto on_response_available = entry->on_response_available) {
            entry->on_response_available = nullptr;
            on_response_available->function()(move(preloaded_response));
        } else if (!entry->cancelled) {
            entry->response = move(preloaded_response);
        }
    });

    // The fetch stays alive via ResourceLoader's GC::Root callbacks for the duration of the
    // network request, so we don't need to retain the FetchController.
    auto controller = Fetch::Fetching::fetch(document.relevant_settings_object(), request, Fetch::Infrastructure::FetchAlgorithms::create(move(fetch_algorithms_input)));
    if (!entry)
        return;
    entry->controller = controller;
    // NB: Not before fetching, as the fetch looks for a preload to consume itself.
    document.map_of_preloaded_resources().set(key, *entry);

    // NB: A stopped fetch cancels its entry, so no fetch waits for a response that may never come.
    controller->set_stop_steps(GC::create_function(GC::Heap::the(), GC::captures(entry), [](auto& entry) {
        entry->cancel();
    }));
}

Utf16String utf16_string_from_preload_scanner(RustFfiHtmlUtf16View view)
{
    return Utf16String::from_utf16(utf16_view_from_ffi(view));
}

bool media_attribute_matches_environment(DOM::Document const& document, RustFfiPreloadScannerEntry const& entry)
{
    auto media = utf16_string_from_preload_scanner(entry.media);
    return CSS::RustMediaList::parse(media).evaluate(document);
}

// Speculatively fetches url the way "fetch a single module script" would for a module script element or a modulepreload
// link (a CORS-mode request carrying the script fetch options the element's attributes give) — so, the response is the
// one the real fetch later finds in the HTTP cache. A potential-CORS request won't work here; a module script is always
// fetched in CORS mode, and a server that only sends Access-Control-Allow-Origin in reply to an Origin header answers
// a no-cors request without it. So the real fetch, served that response from the cache, fails its CORS check.
// https://html.spec.whatwg.org/multipage/webappapis.html#fetch-a-single-module-script
void issue_speculative_module_fetch(DOM::Document& document, URL::URL const& url, RustFfiPreloadScannerEntry const& entry, Fetch::Infrastructure::Request::Destination destination, Fetch::Infrastructure::Request::ParserMetadata parser_metadata)
{
    auto& settings_object = document.relevant_settings_object();
    auto integrity_metadata = entry.integrity_present
        ? utf16_string_from_preload_scanner(entry.integrity)
        : resolve_a_module_integrity_metadata(url, settings_object);
    ScriptFetchOptions options {
        .cryptographic_nonce = utf16_string_from_preload_scanner(entry.nonce),
        .integrity_metadata = move(integrity_metadata),
        .parser_metadata = parser_metadata,
        .credentials_mode = cors_settings_attribute_credentials_mode(cors_setting_from_preload_scanner(entry.cors_setting)),
        .referrer_policy = ReferrerPolicy::from_string(utf16_string_from_preload_scanner(entry.referrer_policy)).value_or(ReferrerPolicy::ReferrerPolicy::EmptyString),
        .fetch_priority = Fetch::Infrastructure::request_priority_from_string(utf16_string_from_preload_scanner(entry.fetch_priority)).value_or(Fetch::Infrastructure::Request::Priority::Auto),
    };

    // NB: A speculative fetch must not populate the module map. A CSP meta element can appear between the parser's
    //     current position and this link, and the real modulepreload fetch must apply that policy before it can reuse
    //     the response. This request may warm the HTTP cache, while the real link remains authoritative.
    auto request = Fetch::Infrastructure::Request::create();
    request->set_url(url);
    request->set_mode(Fetch::Infrastructure::Request::Mode::CORS);
    request->set_referrer(Fetch::Infrastructure::Request::Referrer::Client);
    request->set_client(settings_object.address());
    request->set_destination(destination);
    if (first_is_one_of(destination,
            Fetch::Infrastructure::Request::Destination::Worker,
            Fetch::Infrastructure::Request::Destination::SharedWorker,
            Fetch::Infrastructure::Request::Destination::ServiceWorker))
        request->set_mode(Fetch::Infrastructure::Request::Mode::SameOrigin);
    // NB: The request has no initiator type: only the fetch that uses the response reports its timing.
    set_up_module_script_request(request, options);

    Fetch::Infrastructure::FetchAlgorithms::Input fetch_algorithms_input { Fetch::Engine::BodyIntent::DrainAndDiscard };
    auto algorithms = Fetch::Infrastructure::FetchAlgorithms::create(move(fetch_algorithms_input));
    (void)Fetch::Fetching::fetch(settings_object, request, algorithms);
}

// https://html.spec.whatwg.org/multipage/links.html#link-type-modulepreload
void issue_speculative_modulepreload_fetch(DOM::Document& document, URL::URL const& url, RustFfiPreloadScannerEntry const& entry)
{
    auto destination = destination_from_preload_scanner(entry.destination);
    VERIFY(destination.has_value());

    // The link's script fetch options have parser metadata "not-parser-inserted".
    issue_speculative_module_fetch(document, url, entry, *destination, Fetch::Infrastructure::Request::ParserMetadata::NotParserInserted);
}

// https://html.spec.whatwg.org/multipage/scripting.html#prepare-the-script-element
// A module script element's src is fetched as an external module script graph, whose root request "fetch a single
// module script" builds with destination "script" — and with parser metadata "parser-inserted", since the parser
// inserts the element the speculative parser found.
void issue_speculative_module_script_fetch(DOM::Document& document, URL::URL const& url, RustFfiPreloadScannerEntry const& entry)
{
    issue_speculative_module_fetch(document, url, entry, Fetch::Infrastructure::Request::Destination::Script, Fetch::Infrastructure::Request::ParserMetadata::ParserInserted);
}

}

// The steps of the speculative HTML parser in Rust/src/html/speculative_html_parser.rs reach the document's base URL
// and fetch through these.
extern "C" {
void web_html_speculative_html_parser_document_base_url(DOM::Document&, void* context, void (*on_url)(void*, URL::FFI::RustUrl const*));
void web_html_speculative_fetch(DOM::Document&, URL::FFI::RustUrl const&, RustFfiPreloadScannerEntry const&);
}

void web_html_speculative_html_parser_document_base_url(DOM::Document& document, void* context, void (*on_url)(void*, URL::FFI::RustUrl const*))
{
    auto base_url = document.base_url();
    auto rust_url = base_url.to_rust();
    on_url(context, &rust_url);
}

// NB: A preconnect or dns-prefetch link fetches nothing, so it never goes into the list of speculative fetch URLs. Its
//     effect is what the link element has when the normal HTML parser processes it.
static void warm_up_connection(DOM::Document& document, RustFfiPreloadScannerAction action, URL::URL const& url)
{
    if (!ResourceLoader::is_initialized() || document.is_decoded_svg())
        return;

    // https://html.spec.whatwg.org/multipage/links.html#preconnect
    // https://html.spec.whatwg.org/multipage/links.html#link-type-dns-prefetch:fetch-and-process-the-linked-resource-2
    if (action == RustFfiPreloadScannerAction::Preconnect) {
        // 4. If url's scheme is not an HTTP(S) scheme, then return.
        if (!url.scheme().is_one_of("http"sv, "https"sv))
            return;
        ResourceLoader::the().preconnect(document, url, document.fallback_base_url());
        return;
    }

    ResourceLoader::the().prefetch_dns(document, url, document.fallback_base_url());
}

// https://html.spec.whatwg.org/multipage/parsing.html#speculative-fetch
// NB: Steps 3 and 4, for the element that entry describes, whose URL is url.
void web_html_speculative_fetch(DOM::Document& document, URL::FFI::RustUrl const& rust_url, RustFfiPreloadScannerEntry const& entry)
{
    URL::URL url;
    url.set_from_rust(rust_url);

    switch (entry.action) {
    case RustFfiPreloadScannerAction::Base:
        VERIFY_NOT_REACHED();
    case RustFfiPreloadScannerAction::Preconnect:
    case RustFfiPreloadScannerAction::DnsPrefetch:
        warm_up_connection(document, entry.action, url);
        return;
    case RustFfiPreloadScannerAction::Fetch:
    case RustFfiPreloadScannerAction::ModuleScript:
        break;
    case RustFfiPreloadScannerAction::ModulePreload:
        if (!media_attribute_matches_environment(document, entry))
            return;
        break;
    }

    // 3. Otherwise, if url is already in the list of speculative fetch URLs, then do nothing.
    if (document.has_speculative_fetch_url(url))
        return;

    // 4. Otherwise, fetch url as if the element was processed normally, and add url to the list of speculative fetch
    //    URLs.
    document.add_speculative_fetch_url(url);
    if (entry.action == RustFfiPreloadScannerAction::ModulePreload)
        issue_speculative_modulepreload_fetch(document, url, entry);
    else if (entry.action == RustFfiPreloadScannerAction::ModuleScript)
        issue_speculative_module_script_fetch(document, url, entry);
    else
        issue_speculative_fetch(document, url, destination_from_preload_scanner(entry.destination), cors_setting_from_preload_scanner(entry.cors_setting));
}

}
