#!/usr/bin/env bash
#
# POSTs a Slack payload (built by format_slack_message.py or
# generate_loc_report.py) to an incoming webhook.
#
# Required env:
#   SLACK_WEBHOOK_NAME  The secret to post to. The webhook is read from that
#                       secret's own variable, and from no other:
#                         ETHLAMBDA_INTERNO_SLACK_WEBHOOK        WEBHOOK_INTERNO
#                         ETHLAMBDA_NOTIFICATIONS_SLACK_WEBHOOK  WEBHOOK_NOTIFICATIONS
#                         ETHLAMBDA_GENERAL_SLACK_WEBHOOK        WEBHOOK_GENERAL
#                         ETHLAMBDA_TEST_SLACK_WEBHOOK           WEBHOOK_TEST
#                       A step sets the variable of each secret it may post
#                       to, from that secret alone, and names one here. When
#                       the named one is empty nothing is sent, so a missing
#                       secret never sends a card to another channel. (Choosing
#                       the secret in the workflow, `cond && secrets.A ||
#                       secrets.B`, does exactly that: GitHub evaluates
#                       `true && '' || secrets.B` to secrets.B.)
# Optional env:
#   SLACK_MAX_TIME      Seconds one attempt may take (default 30).
#
# The webhook is handed to curl on stdin, so it never reaches a process list.
#
# Delivered means HTTP 200 with the body `ok`. A redirect is an error and is
# not followed. 429 (after its Retry-After, at most 30 seconds), 500, 502, 503
# and 504 are retried up to twice, and so is a network failure that sent
# nothing (DNS, connection refused, a connect timeout). Any other failure
# before sending (a bad URL, a certificate) fails at once. A failure after the
# request went out, such as a timeout waiting for the answer, is not retried:
# Slack may have posted the card already, and a retry would post it twice.
#
# Usage: publish_slack.sh <payload_file>

set -euo pipefail

PAYLOAD_FILE="${1:?payload file required}"
WEBHOOK_NAME="${SLACK_WEBHOOK_NAME:-}"
MAX_ATTEMPTS=3
MAX_RETRY_AFTER=30

if [[ ! -s "$PAYLOAD_FILE" ]]; then
    echo "::error::Slack payload '$PAYLOAD_FILE' is missing or empty"
    exit 1
fi

case "$WEBHOOK_NAME" in
    ETHLAMBDA_INTERNO_SLACK_WEBHOOK) webhook="${WEBHOOK_INTERNO:-}" ;;
    ETHLAMBDA_NOTIFICATIONS_SLACK_WEBHOOK) webhook="${WEBHOOK_NOTIFICATIONS:-}" ;;
    ETHLAMBDA_GENERAL_SLACK_WEBHOOK) webhook="${WEBHOOK_GENERAL:-}" ;;
    ETHLAMBDA_TEST_SLACK_WEBHOOK) webhook="${WEBHOOK_TEST:-}" ;;
    *)
        echo "::error::SLACK_WEBHOOK_NAME is '$WEBHOOK_NAME', which is not one of the Slack webhook secrets"
        exit 1
        ;;
esac

if [[ -z "$webhook" ]]; then
    echo "::error::$WEBHOOK_NAME resolved to an empty value: check that the secret exists and that this step passes it. Nothing was sent, to this or any other channel."
    exit 1
fi

max_time="${SLACK_MAX_TIME:-30}"
if ! [[ "$max_time" =~ ^[1-9][0-9]{0,3}$ ]]; then
    echo "::error::SLACK_MAX_TIME must be a number of seconds from 1 to 9999, got '$max_time'"
    exit 1
fi

# `url = "..."` in curl's config syntax, which treats `\` and `"` as escapes.
escaped_webhook=${webhook//\\/\\\\}
escaped_webhook=${escaped_webhook//\"/\\\"}
webhook_config="url = \"$escaped_webhook\""

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

attempt=1
while :; do
    rc=0
    # No `--location`, so a redirect is answered, not followed. `-q`, which
    # only works as the first argument, skips any .curlrc on the runner, whose
    # `location` or `retry` would undo that and the retry rules above.
    # `Expect:` keeps curl from sending the headers alone first, so a request
    # either went out or did not.
    written=$(curl -q --config - --silent --show-error \
        --connect-timeout 10 --max-time "$max_time" \
        --output "$work/body" --dump-header "$work/headers" \
        --write-out '%{http_code} %{size_upload}' \
        -X POST \
        -H 'Content-Type: application/json; charset=utf-8' \
        -H 'Expect:' \
        --data-binary @"$PAYLOAD_FILE" <<< "$webhook_config") || rc=$?
    status=""
    uploaded=""
    read -r status uploaded <<< "$written" || true
    # There is no body file when curl got no answer.
    full=""
    answer=""
    shown=""
    if [[ -f "$work/body" ]]; then
        # Delivered needs the whole body to be `ok`, give or take surrounding
        # whitespace. A NUL is kept as `?`, here and below, since bash would
        # drop it.
        full=$(LC_ALL=C tr '\0' '?' < "$work/body")
        full="${full#"${full%%[![:space:]]*}"}"
        full="${full%"${full##*[![:space:]]}"}"
        # Slack's answer on one line, so it cannot start a workflow command.
        # Only for messages, which show at most 500 bytes of it.
        answer=$(head -c 500 "$work/body" | LC_ALL=C tr '\r\n\0' '  ?')
        answer="${answer#"${answer%%[![:space:]]*}"}"
        answer="${answer%"${answer##*[![:space:]]}"}"
        body_size=$(wc -c < "$work/body")
        body_size=$((body_size))
        if [[ "$body_size" -gt 500 ]]; then
            shown=" (first 500 of $body_size bytes)"
        fi
        rm -f "$work/body"
    fi

    if [[ "$rc" -eq 0 ]]; then
        if [[ "$status" == "200" && "$full" == "ok" ]]; then
            echo "Posted to $WEBHOOK_NAME"
            exit 0
        fi
        case "$status" in
            3??)
                echo "::error::Slack answered the post to $WEBHOOK_NAME with a redirect (HTTP $status), which is not followed: check the webhook URL"
                exit 1
                ;;
            429 | 500 | 502 | 503 | 504)
                reason="HTTP $status, answer '$answer'$shown"
                ;;
            *)
                echo "::error::Slack did not accept the post to $WEBHOOK_NAME: HTTP $status, answer '$answer'$shown"
                exit 1
                ;;
        esac
    elif [[ "$rc" -eq 6 || "$rc" -eq 7 ]] || { [[ "$uploaded" == "0" ]] && [[ "$rc" -eq 28 || "$rc" -eq 35 || "$rc" -eq 56 ]]; }; then
        reason="curl exit $rc before the request was sent"
    elif [[ "$uploaded" == "0" ]]; then
        echo "::error::The post to $WEBHOOK_NAME failed before the request was sent (curl exit $rc), so nothing was posted"
        exit 1
    else
        if [[ "$rc" -eq 28 ]]; then
            what="timed out after ${max_time}s waiting for Slack's answer"
        else
            what="failed after the request was sent (curl exit $rc)"
        fi
        echo "::error::The post to $WEBHOOK_NAME $what, so Slack may or may not have posted the card. It is not sent again, which could post it twice: check the channel."
        exit 1
    fi

    if [[ "$attempt" -ge "$MAX_ATTEMPTS" ]]; then
        echo "::error::Slack did not accept the post to $WEBHOOK_NAME after $attempt attempts: $reason"
        exit 1
    fi
    delay=2
    if [[ "$status" == "429" ]]; then
        retry_after=$(sed -n 's/^[Rr][Ee][Tt][Rr][Yy]-[Aa][Ff][Tt][Ee][Rr]:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$work/headers" | tail -n 1)
        if [[ -n "$retry_after" ]]; then
            if [[ "${#retry_after}" -gt 4 ]]; then
                delay=$MAX_RETRY_AFTER
            else
                delay=$((10#$retry_after))
            fi
            if [[ "$delay" -gt "$MAX_RETRY_AFTER" ]]; then
                delay=$MAX_RETRY_AFTER
            elif [[ "$delay" -lt 1 ]]; then
                delay=1
            fi
        fi
    fi
    echo "::warning::Attempt $attempt to post to $WEBHOOK_NAME failed ($reason); retrying in ${delay}s"
    sleep "$delay"
    attempt=$((attempt + 1))
done
