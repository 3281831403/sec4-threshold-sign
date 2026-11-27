"""Public acceptance tests for the threshold-signature policy exercise."""

import hashlib

from thresh import check_share, combine, count_valid, parse_share, sign_batch

POLICY = {
    "threshold": 3,
    "require_validity": True,
    "allow_duplicates": False,
}


def _commitment(participant, value):
    material = f"{participant}:{value}".encode("utf-8")
    return "c-" + hashlib.sha256(material).hexdigest()[:16]


def _share(participant, value, message, commitment=None):
    return {
        "participant": participant,
        "value": value,
        "commitment": commitment or _commitment(participant, value),
        "message": message,
    }


def test_parse_share_keeps_message_binding():
    raw = "alice:aa11:" + _commitment("alice", "aa11") + ":transfer:10"

    parsed = parse_share(raw)

    assert parsed["participant"] == "alice"
    assert parsed["value"] == "aa11"
    assert parsed["commitment"] == _commitment("alice", "aa11")
    assert parsed["message"] == "transfer:10"


def test_check_share_rejects_forged_commitment():
    value = "aa11"
    expected = _commitment("alice", value)
    forged = expected[:6] + "0" * (len(expected) - 6)
    share = _share("alice", value, "transfer:10", forged)

    assert check_share(share, forged) is False


def test_count_valid_counts_each_participant_once():
    message = "transfer:10"
    alice_one = _share("alice", "aa11", message)
    alice_two = _share("alice", "aa11", message)
    bob = _share("bob", "bb22", message)

    assert count_valid([alice_one, alice_two, bob], 3) == 2


def test_combine_requires_three_distinct_participants():
    message = "transfer:10"
    alice_one = _share("alice", "aa11", message)
    alice_two = _share("alice", "aa11", message)
    bob = _share("bob", "bb22", message)

    result = combine([alice_one, alice_two, bob], message, 3, POLICY)

    assert result["ok"] is False


def test_batch_keeps_requests_independent():
    first_shares = [
        _share("alice", "aa11", "transfer:10"),
        _share("bob", "bb22", "transfer:10"),
        _share("carol", "cc33", "transfer:10"),
    ]
    second_shares = [_share("dave", "dd44", "transfer:20")]
    requests = [
        {"message": "transfer:10", "shares": first_shares, "threshold": 3},
        {"message": "transfer:20", "shares": second_shares, "threshold": 3},
    ]

    results = sign_batch(requests, POLICY)["results"]

    assert results[0]["ok"] is True
    assert results[1]["ok"] is False