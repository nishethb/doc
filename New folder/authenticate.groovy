/**
 * ============================================================================
 * HRT (High Risk Transaction) Authentication Script
 * PingGateway (IDG) — ScriptableHandler
 *
 * Purpose:
 *   Initiates a High Risk Transaction by:
 *   1. Authenticating the calling application by validating its Bearer token
 *      DTB fetches an access_token from AIC (client_credentials grant) and
 *      sends it here as: Authorization: Bearer <access_token>
 *      IDG calls AIC /tokeninfo to verify the Bearer token — no credentials
 *      are stored in IDG and no Basic Auth forwarding happens.
 *   2. Generating a unique transaction ID (xsmid) for this HRT session
 *   3. Returning the xsmid to the calling application (DTB/DSH)
 *
 * Flow:
 *   DTB fetches Bearer token from AIC → DTB sends Bearer to IDG
 *   → IDG calls AIC /tokeninfo to verify → if valid, IDG generates xsmid
 *
 * Request Format:
 *   POST /server-api/authenticate
 *   Authorization: Bearer <access_token>
 *   Content-Type: application/json
 *   {}
 *
 * Response Format:
 *   Success: { "error_code": 0, "headers": { "session_id": "<xsmid>", "type": "session_id" }, "data": { ... } }
 *   Failure: { "error_code": 401, "error_message": "Unauthorized", "data": "" }
 *
 * Error Codes:
 *   0   — Success, xsmid generated
 *   401 — Unauthorized (Bearer token missing, invalid or expired)
 * ============================================================================
 */

import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.util.UUID
import java.util.Base64
import org.forgerock.http.protocol.Response
import org.forgerock.http.protocol.Status
import org.forgerock.util.promise.Promises

// ── CONFIGURATION ─────────────────────────────────────────────────────────────
def AIC_BASE       = 'https://openam-kpmg-enablement.forgeblocks.com'
def REALM          = '/am/oauth2/realms/root/realms/alpha'
def AIC_TOKENINFO  = "${AIC_BASE}${REALM}/tokeninfo"

// ── STEP 1: EXTRACT BEARER TOKEN FROM AUTHORIZATION HEADER ───────────────────
// DTB fetches an access_token from AIC using client_credentials and sends it here.
// IDG verifies it via /tokeninfo — no credentials stored in IDG.
def authHeader = request.headers.getFirst('Authorization') ?: ''

if (!authHeader.startsWith('Bearer ')) {
    logger.error('[Authenticate] Missing Bearer token in Authorization header')
    def r = new Response(Status.UNAUTHORIZED)
    r.headers.put('Content-Type', 'application/json')
    r.entity.string = JsonOutput.toJson([
        error_message: 'Unauthorized — missing Bearer token',
        data         : '',
        error_code   : 401
    ])
    return r
}

def bearerToken = authHeader.substring(7).trim()
logger.info('[Authenticate] Bearer token received, verifying with AIC /tokeninfo...')

// ── STEP 2: VERIFY BEARER TOKEN WITH AIC /tokeninfo ──────────────────────────
// AIC /tokeninfo validates the token and returns its claims.
// 200 = valid, 4xx = invalid / expired.
def tokenInfoReq = new Request()
tokenInfoReq.method = 'GET'
tokenInfoReq.uri    = new URI(AIC_TOKENINFO)
tokenInfoReq.headers.put('Authorization', 'Bearer ' + bearerToken)

return http.send(tokenInfoReq).then(
    { tiResp ->
        def statusCode = tiResp.status.code as int
        def raw        = tiResp.entity.string

        logger.info('[Authenticate] AIC /tokeninfo status: {}', statusCode)

        if (statusCode != 200) {
            logger.error('[Authenticate] Bearer token rejected by AIC — status: {}, body: {}', statusCode, raw)
            def r = new Response(Status.UNAUTHORIZED)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'Unauthorized — invalid or expired Bearer token',
                data         : '',
                error_code   : 401
            ])
            return r
        }

        logger.info('[Authenticate] Bearer token verified ✅')

        // ── STEP 3: GENERATE xsmid (Transaction ID) ───────────────────────────
        def xsmid = UUID.randomUUID().toString()
        logger.info('[Authenticate] xsmid generated: {}', xsmid)

        // ── STEP 4: BUILD AND RETURN RESPONSE ─────────────────────────────────
        def r = new Response(Status.OK)
        r.headers.put('Content-Type', 'application/json')
        r.entity.string = JsonOutput.toJson([
            error_message: '',
            headers      : [
                session_id: xsmid,
                type      : 'session_id'
            ],
            data         : [
                data             : [
                    json_data: [
                        action           : 'CHALLENGE',
                        rsaTransactionId : 'N/A',
                        xsmid            : xsmid
                    ]
                ],
                state              : 'completed',
                application_data   : '',
                assertions_complete: true,
                token              : ''
            ],
            error_code   : 0
        ])

        logger.info('[Authenticate] Response sent — xsmid: {}', xsmid)
        return r
    },
    { err ->
        logger.error('[Authenticate] AIC /tokeninfo call failed: {}', err)
        def r = new Response(Status.INTERNAL_SERVER_ERROR)
        r.headers.put('Content-Type', 'application/json')
        r.entity.string = JsonOutput.toJson([
            error_message: 'IDG internal error: ' + (err?.getMessage() ?: 'Unknown'),
            data         : '',
            error_code   : 1
        ])
        return r
    }
)