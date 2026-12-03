"""Shared local technical checks: never visits, resolves or executes a submitted URL."""
from .email_tools import check_content, check_email
from .schemas import Extracted, Finding
from .url_tools import check_url

MAX_LINKS = 20


def dedupe(items: list[Finding]) -> list[Finding]:
    result, seen = [], set()
    for item in items:
        key = (item.tool, item.detail)
        if key not in seen:
            result.append(item)
            seen.add(key)
    return result


def collect_findings(extracted: Extracted, *, url_check=check_url,
                     email_check=check_email, content_check=check_content):
    found = []
    if extracted.links:
        found.append(Finding(tool='links', severity='info', detail=f'{len(extracted.links)} link(s) found.'))
    for link in extracted.links[:MAX_LINKS]:
        found.extend(url_check(link))
    if len(extracted.links) > MAX_LINKS:
        found.append(Finding(tool='links', severity='low', detail=f'Only the first {MAX_LINKS} links were checked.'))
    if extracted.source == 'email':
        found.extend(email_check(extracted))
    found.extend(content_check(extracted))
    return dedupe(found)
