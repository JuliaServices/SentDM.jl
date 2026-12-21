# Compiled with `juliac --trim=safe` in CI to check that the calls, error parsing,
# webhook verification, and webhook parsing stay trim-safe. The calls go to a
# closed local port, so they fail to connect and nothing reaches Sent.
using SentDM

function unreachable(name::String, call::F)::Bool where {F}
    try
        call()
        println(Core.stdout, name, ": unexpected answer")
        return false
    catch e
        e isa SentDM.ApiError && rethrow()
        println(Core.stdout, name, " to a closed port failed: ", nameof(typeof(e)))
        return true
    end
end

function calls()::Bool
    sent = unreachable("send_message", () -> SentDM.send_message(; to = "+18015550123",
        idempotency_key = "trim-1", template_id = "7ba7b820-9dad-11d1-80b4-00c04fd430c8",
        parameters = Dict("code" => "123456"), from = "+18015550100"))
    found = unreachable("find_contact", () -> SentDM.find_contact("+18015550123"))
    updated = unreachable("update_contact", () -> SentDM.update_contact(
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8"; opt_out = true, idempotency_key = "trim-2"))
    tmpl = unreachable("get_template", () -> SentDM.get_template("9ba7b840-9dad-11d1-80b4-00c04fd430c8"))
    chan = unreachable("get_sms_channel", () -> SentDM.get_sms_channel("US", "TEN_DLC"))
    return sent && found && updated && tmpl && chan
end

function (@main)(args::Vector{String})::Cint
    calls_failed = SentDM.with_sentdm(calls, "trim-key"; base_url = "http://127.0.0.1:1")

    # HTTP.request answers with the body as bytes.
    err = SentDM._api_error(SentDM.HTTP.Response(400, ["X-Request-Id" => "req_1"], Vector{UInt8}(
        "{\"success\":false,\"error\":{\"code\":\"VALIDATION_002\",\"message\":\"Invalid phone number format\"}}")))
    parsed = err.status == 400 && err.code == "VALIDATION_002" &&
        err.message == "Invalid phone number format" && err.request_id == "req_1" &&
        !SentDM.is_retryable(err) &&
        SentDM.is_retryable(SentDM.ApiError(409, "CONFLICT_001", "in flight", nothing))
    println(Core.stdout, "ApiError parsed: ", parsed)

    secret = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    id = "msg_2LJcP4oRIbOmFrzTeST5bJ9JvAR"
    timestamp = "1730000000"
    body = Vector{UInt8}("{\"field\":\"contact\",\"event\":\"contact.opt_out\",\"payload\":{\"from\":\"+18015550123\",\"opt_out\":true}}")
    signature = "v1,C2jACI3JTSHyzqA7rMd2uDoIaaDe61gi2ccKVOgyItc="
    verified = SentDM.verify_webhook(body, id, timestamp, signature, secret; now_unix = Int64(1730000000))
    event = SentDM.parse_webhook(body)["event"]
    request = SentDM.HTTP.Request("POST", "/callback",
        ["webhook-id" => id, "webhook-timestamp" => timestamp, "webhook-signature" => signature], body)
    from_request = SentDM.verify_webhook(request, secret; now_unix = Int64(1730000000))
    parsed_event = SentDM.parse_webhook(request)["event"]
    webhook = verified && from_request && event isa String && event == "contact.opt_out" &&
        parsed_event isa String && parsed_event == event
    println(Core.stdout, "webhook verified & parsed: ", webhook)
    return calls_failed && parsed && webhook ? 0 : 1
end
