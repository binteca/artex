"""Join the limited WAF feed to an optional verified filesystem restore."""
from datetime import date, datetime, timezone
import re


def count(value):
    if type(value) is not int or not 0 <= value <= 1_000_000_000:
        raise ValueError("Invalid WAF count")
    return value


def utc(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Missing WAF timestamp timezone")
    return stamp.astimezone(timezone.utc)


def window(evidence, restore=None):
    observed = utc(evidence["observed"])
    if restore is not None:
        snapshot = utc(restore["snapshotAt"])
        verified = utc(restore["at"])
        if (restore["claim"] != "binteca-waf-data" or
                restore["verifiedAllBlocks"] is not True or
                restore["stateJSONReadable"] is not True or
                not restore["backup"] or not re.fullmatch("[a-f0-9]{64}", restore["treeSHA256"]) or
                count(restore["uniqueBlocks"]) == 0 or verified < snapshot or snapshot > observed):
            raise ValueError("Invalid WAF restore evidence")
    days = {}
    for row in evidence["waf"]:
        day = row["day"]
        if date.fromisoformat(day).isoformat() != day or day in days or date.fromisoformat(day) > observed.date():
            raise ValueError("Invalid or duplicate WAF sample date")
        statuses = row["counts"]
        if any(not re.fullmatch("[1-5][0-9]{2}", code) for code in statuses):
            raise ValueError("Invalid WAF response status")
        sampled = count(row["returned"])
        if sampled != sum(count(n) for n in statuses.values()) or sampled > 500:
            raise ValueError("Inconsistent WAF sample")
        hits = statuses.get("200", 0)
        item = {"Day": day, "Sample": {"Alerts": sampled, "HTTP200": hits}}
        if restore is not None:
            archived = restore["byDay"].get(day)
            if date.fromisoformat(day) >= snapshot.date() or archived is None or archived["last500"] != statuses:
                raise ValueError("WAF restore does not match the completed UTC day and sample")
            total, responses = count(archived["privateFileAlerts"]), count(archived["http200"])
            if sampled != min(total, 500) or hits > responses or sampled - hits > total - responses:
                raise ValueError("Restored WAF counts contradict the sample")
            item["Restored"] = {"Alerts": total, "HTTP200": responses}
        days[day] = item
    return [days[day] for day in sorted(days)]
