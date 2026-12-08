# FIXME: Send wake-all-pending-transfers.patch upstream. RequestServer needs it to use CURLOPT_PIPEWAIT, and goes without
#        when it is missing.
# FIXME: Send wait-for-http2-stream-limit.patch upstream. It keeps curl from opening more HTTP/2 streams before the server
#        tells its limit than strict servers like www.heise.de accept.
# FIXME: Drop poll-idle-connection-input.patch once curl is updated past 8.23.0: It backports curl/curl@ef6b17cf12d4, which
#        keeps an HTTP/1.1 connection with stray input pending from being reused.
# FIXME: Send preconnect.patch upstream. RequestServer needs it for later requests to reuse the connection of a
#        preconnect. Without it, a preconnect's connection is never reused, so preconnecting only resolves the host.
# FIXME: Send coalesce.patch upstream. RequestServer uses it to have requests to a host reuse an HTTP/2 connection to
#        another host that may serve them, as browsers do. Without it, each host gets connections of its own.
# NB: This is vcpkg's own curl port with five more patches. To update curl, update the version in vcpkg.json here.
set(ladybird_curl_patches "${CMAKE_CURRENT_LIST_DIR}/wake-all-pending-transfers.patch" "${CMAKE_CURRENT_LIST_DIR}/poll-idle-connection-input.patch" "${CMAKE_CURRENT_LIST_DIR}/wait-for-http2-stream-limit.patch" "${CMAKE_CURRENT_LIST_DIR}/preconnect.patch" "${CMAKE_CURRENT_LIST_DIR}/coalesce.patch")
set(CURRENT_PORT_DIR "${VCPKG_ROOT_DIR}/ports/curl")

macro(vcpkg_from_github)
    _vcpkg_from_github(${ARGN} ${ladybird_curl_patches})
endmacro()

include("${CURRENT_PORT_DIR}/portfile.cmake")
