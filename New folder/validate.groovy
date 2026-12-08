/**
 * ============================================================================
 * HRT (High Risk Transaction) Validation Script
 * PingGateway (IDG) — ScriptableHandler
 *
 * Purpose:
 *   Validates a High Risk Transaction by:
 *   1. Authenticating the calling application by verifying its Bearer token
 *      DTB fetches an access_token from AIC (client_credentials grant) and
 *      sends it here as: Authorization: Bearer <access_token>
 *      IDG calls AIC /tokeninfo to verify — no credentials stored in IDG.
 *   2. Parsing and validating the HRT access token from the request body
 *   3. Verifying the HRT access token with AIC via /tokeninfo
 *   4. Matching ciam.transactionId in the HRT token against the xsmid in the request
 *   5. Revoking the HRT token after APPROVED (single-use enforcement)
 *
 * Request Format:
 *   POST /token/validate
 *   Authorization: Bearer <access_token>   ← DTB's client credentials token
 *   Content-Type: application/json
 *   {
 *     "claims_on_response": false,
 *     "params": { "xsmid": "<transaction-id>" },
 *     "token": "<hrt-access-token>",        ← HRT journey token (contains ciam.transactionId)
 *     "policy": "dtb_hrt_auth"
 *   }
 *
 * Response:
 *   Success : { "error_code": 0, "error_message": "Transaction validated successfully", "data": { "status": "APPROVED", "xsmid": "..." } }
 *   Failure : { "error_code": 1/401/5002, "error_message": "...", "data": "" }
 *
 * Error Codes:
 *   0    — Success, transaction approved
 *   1    — Validation failed (HRT token invalid, xsmid mismatch, decode error)
 *   401  — Unauthorized (Bearer token missing, invalid or expired)
 *   5002 — HRT token has expired or been revoked
 *
 * Token Revocation:
 *   After APPROVED, IDG revokes the HRT access token using hardcoded ig-poc-client
 *   credentials (acceptable for POC). Fire-and-forget — revocation does not block
 *   the APPROVED response. The Promise from http.send() is intentionally NOT returned
 *   (returning it would cause "Expecting Response, got PromiseImpl" error).
 *
 * Async Architecture Note:
 *   PingGateway's ScriptableHandler unwraps a single top-level Promise.
 *   Returning a Promise from inside a .then() callback causes PromiseImpl error.
 *   Solution: use .thenAsync() where the callback itself returns a Promise,
 *   so the outer chain stays flat.
 *
 *   Chain:
 *     http.send(bearerVerifyReq)    ← Step 1: verify DTB's Bearer token
 *       .thenAsync(...)             ← Steps 2-7 (sync) + Step 8: verify HRT token (async)
 *       .then(...)                  ← Steps 9-11: xsmid match, revoke, return response
 * ============================================================================
 */

import groovy.json.JsonSlurper
import groovy.json.JsonOutput
import java.util.Base64
import org.forgerock.http.protocol.Response
import org.forgerock.http.protocol.Status
import org.forgerock.util.promise.Promises

// ── CONFIGURATION ─────────────────────────────────────────────────────────────
def AIC_BASE      = 'https://openam-kpmg-enablement.forgeblocks.com'
def REALM         = '/am/oauth2/realms/root/realms/alpha'
def AIC_TOKENINFO = "${AIC_BASE}${REALM}/tokeninfo"
def AIC_REVOKE    = "${AIC_BASE}${REALM}/token/revoke"

// ── HARDCODED ig-poc-client CREDENTIALS (POC only) ───────────────────────────
// Used ONLY for token revocation after APPROVED. The issuing client must revoke.
// For production: replace with IDG secret store lookup.
def POC_CLIENT_ID  = 'ig-poc-client'
def POC_CLIENT_SEC = 'Password@123'

// ── STEP 1: EXTRACT BEARER TOKEN FROM AUTHORIZATION HEADER ───────────────────
// DTB fetches an access_token from AIC using client_credentials and sends it here.
// IDG verifies it via /tokeninfo — no credentials stored in IDG.
def authHeader = request.headers.getFirst('Authorization') ?: ''

if (!authHeader.startsWith('Bearer ')) {
    logger.error('[Validate] Missing Bearer token in Authorization header')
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
logger.info('[Validate] Bearer token received, verifying with AIC /tokeninfo...')

// ── SHARED STATE (script-level, bridges thenAsync → then scope) ──────────────
def ctx = [
    xsmid: '',
    jwt  : ''
]

// ── STEP 2: VERIFY BEARER TOKEN WITH AIC /tokeninfo ──────────────────────────
def bearerVerifyReq = new Request()
bearerVerifyReq.method = 'GET'
bearerVerifyReq.uri    = new URI(AIC_TOKENINFO)
bearerVerifyReq.headers.put('Authorization', 'Bearer ' + bearerToken)

return http.send(bearerVerifyReq).thenAsync(
    { bearerResp ->
        def bearerStatus = bearerResp.status.code as int
        def bearerRaw    = bearerResp.entity.string

        logger.info('[Validate] AIC /tokeninfo (Bearer) status: {}', bearerStatus)

        if (bearerStatus != 200) {
            logger.error('[Validate] Bearer token rejected by AIC — status: {}, body: {}', bearerStatus, bearerRaw)
            def r = new Response(Status.UNAUTHORIZED)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'Unauthorized — invalid or expired Bearer token',
                data         : '',
                error_code   : 401
            ])
            return Promises.newResultPromise(r)
        }

        logger.info('[Validate] Bearer token verified ✅ — caller is authenticated')

        // ── STEP 3: PARSE REQUEST BODY ────────────────────────────────────────
        def jwt    = ''
        def xsmid  = ''
        def policy = ''

        try {
            def bodyText = request.entity.string ?: '{}'
            def body     = new JsonSlurper().parseText(bodyText)

            jwt    = body?.token              ?: ''
            policy = body?.policy             ?: ''
            xsmid  = body?.params?.xsmid      ?: ''

            ctx.xsmid = xsmid
            ctx.jwt   = jwt

            logger.info('[Validate] policy: {}, xsmid: {}, HRT token length: {}', policy, xsmid, jwt.length())

        } catch(e) {
            logger.error('[Validate] Body parse error: {}', e)
            def r = new Response(Status.BAD_REQUEST)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'Invalid JSON request body',
                data         : '',
                error_code   : 1
            ])
            return Promises.newResultPromise(r)
        }

        // ── STEP 4: VALIDATE REQUIRED INPUTS ─────────────────────────────────
        if (!jwt?.trim()) {
            logger.error('[Validate] token is missing from body')
            def r = new Response(Status.BAD_REQUEST)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'token is required',
                data         : '',
                error_code   : 1
            ])
            return Promises.newResultPromise(r)
        }

        if (!xsmid?.trim()) {
            logger.error('[Validate] params.xsmid is missing from body')
            def r = new Response(Status.BAD_REQUEST)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'params.xsmid is required',
                data         : '',
                error_code   : 1
            ])
            return Promises.newResultPromise(r)
        }

        // ── STEP 5: DECODE HRT JWT LOCALLY ───────────────────────────────────
        // Local decode only for logging/expiry check.
        // Cryptographic verification is done by AIC in Step 6.
        def jwtClaims = [:]
        try {
            def jwtParts = jwt.trim().split('\\.')
            if (jwtParts.length < 3) throw new Exception('Invalid JWT format')
            def pad   = jwtParts[1] + '=' * ((4 - jwtParts[1].length() % 4) % 4)
            jwtClaims = new JsonSlurper().parseText(
                            new String(Base64.urlDecoder.decode(pad), 'UTF-8')
                        )
            logger.info('[Validate] HRT JWT ciam.transactionId: {}', jwtClaims?.ciam?.transactionId ?: 'NOT PRESENT')
            logger.info('[Validate] HRT JWT sub: {}, exp: {}', jwtClaims?.sub ?: 'n/a', jwtClaims?.exp ?: 'n/a')
        } catch(e) {
            logger.error('[Validate] HRT JWT decode error: {}', e)
            def r = new Response(Status.OK)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'JWT decode failed',
                data         : '',
                error_code   : 1
            ])
            return Promises.newResultPromise(r)
        }

        // ── STEP 6: CHECK HRT TOKEN EXPIRY ───────────────────────────────────
        def now = (long)(System.currentTimeMillis() / 1000)
        def exp = jwtClaims?.exp ? (jwtClaims.exp as long) : 0L
        logger.info('[Validate] now={} exp={} diff={}s', now, exp, (exp - now))

        if (exp > 0 && now > exp) {
            logger.error('[Validate] HRT JWT EXPIRED')
            def r = new Response(Status.OK)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'Token has expired',
                data         : '',
                error_code   : 5002
            ])
            return Promises.newResultPromise(r)
        }

        // ── STEP 7: VERIFY HRT TOKEN WITH AIC /tokeninfo ─────────────────────
        // This is a DIFFERENT token from the caller's Bearer token (Step 1).
        // The HRT access token is issued by the AIC journey and contains ciam.transactionId.
        logger.info('[Validate] Calling AIC /tokeninfo for HRT access token...')

        def hrtVerifyReq = new Request()
        hrtVerifyReq.method = 'GET'
        hrtVerifyReq.uri    = new URI(AIC_TOKENINFO)
        hrtVerifyReq.headers.put('Authorization', 'Bearer ' + jwt.trim())

        // Return this Promise — thenAsync flattens it so .then() below gets the Response
        return http.send(hrtVerifyReq)
    },
    { err ->
        logger.error('[Validate] AIC /tokeninfo (Bearer) call failed: {}', err)
        def r = new Response(Status.INTERNAL_SERVER_ERROR)
        r.headers.put('Content-Type', 'application/json')
        r.entity.string = JsonOutput.toJson([
            error_message: 'IDG internal error: ' + (err?.getMessage() ?: 'Unknown'),
            data         : '',
            error_code   : 1
        ])
        return Promises.newResultPromise(r)
    }
).then(
    { hrtResp ->
        // Receives the AIC /tokeninfo response for the HRT access token
        def raw        = hrtResp.entity.string
        def statusCode = hrtResp.status.code as int

        logger.info('[Validate] AIC /tokeninfo (HRT token) status: {}, body: {}', statusCode, raw)

        // HRT token is invalid, expired or already revoked
        if (statusCode != 200) {
            def tiError = ''
            try { tiError = new JsonSlurper().parseText(raw)?.error ?: '' } catch(e2) {}

            logger.error('[Validate] AIC rejected HRT token — status: {}, error: {}, body: {}', statusCode, tiError, raw)

            def isExpiredOrRevoked = tiError == 'invalid_token' || raw.contains('invalid_token')
            def r = new Response(Status.OK)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: isExpiredOrRevoked ? 'Token has expired or been revoked' : 'access_token validation failed',
                data         : '',
                error_code   : isExpiredOrRevoked ? 5002 : 1
            ])
            return r
        }

        // Parse claims from AIC tokeninfo response
        def claims = new JsonSlurper().parseText(raw)

        // ── STEP 8: EXTRACT ciam.transactionId ───────────────────────────────
        def jwtXsmid = claims?.ciam?.transactionId?.toString() ?: ''
        def ctxXsmid = ctx.xsmid
        def ctxJwt   = ctx.jwt

        logger.info('[Validate] AIC validated HRT token ✅')
        logger.info('[Validate] ciam.transactionId in token: {}', jwtXsmid ?: 'NOT PRESENT')
        logger.info('[Validate] xsmid in params:             {}', ctxXsmid)

        // ── STEP 9: MATCH transactionId AGAINST REQUEST xsmid ────────────────
        if (jwtXsmid && jwtXsmid.trim() == ctxXsmid.trim()) {
            logger.info('[Validate] ✅ xsmid MATCH — APPROVED')

            // Build APPROVED response FIRST, then fire revocation
            def r = new Response(Status.OK)
            r.headers.put('Content-Type', 'application/json')
            r.entity.string = JsonOutput.toJson([
                error_message: 'Transaction validated successfully',
                data         : [
                    status: 'APPROVED',
                    xsmid : ctxXsmid
                ],
                error_code   : 0
            ])

            // ── STEP 10: REVOKE HRT TOKEN (Single-Use Enforcement) ────────────
            // Uses hardcoded ig-poc-client credentials (acceptable for POC).
            // ig-poc-client issued this HRT token so it must be the one to revoke it.
            // Fire-and-forget — do NOT return the Promise (causes PromiseImpl error).
            try {
                def revokeReq = new Request()
                revokeReq.method = 'POST'
                revokeReq.uri    = new URI(AIC_REVOKE)
                revokeReq.headers.put('Content-Type', 'application/x-www-form-urlencoded')
                revokeReq.entity.string =
                    'token='           + URLEncoder.encode(ctxJwt, 'UTF-8') +
                    '&token_type_hint=access_token' +
                    '&client_id='      + URLEncoder.encode(POC_CLIENT_ID,  'UTF-8') +
                    '&client_secret='  + URLEncoder.encode(POC_CLIENT_SEC, 'UTF-8')

                // Intentionally not returned — fire-and-forget
                http.send(revokeReq)
                logger.info('[Validate] HRT token revocation fired ✅ (fire-and-forget)')

            } catch(revokeErr) {
                logger.warn('[Validate] Token revocation error (non-fatal): {}', revokeErr)
            }

            return r
        }

        // ── xsmid MISMATCH — REJECT ───────────────────────────────────────────
        logger.error('[Validate] ❌ ciam.transactionId MISMATCH — token: {}, request: {}', jwtXsmid, ctxXsmid)
        def r = new Response(Status.OK)
        r.headers.put('Content-Type', 'application/json')
        r.entity.string = JsonOutput.toJson([
            error_message: 'access_token validation failed — xsmid mismatch',
            data         : '',
            error_code   : 1
        ])
        return r
    },
    { err ->
        logger.error('[Validate] AIC /tokeninfo (HRT) call failed: {}', err)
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