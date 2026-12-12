import re
from collections.abc import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


TRACKING_PARAMETERS = {
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
}

LANGUAGE_PATH_SEGMENTS = {
    "ar", "de", "en", "es", "fr", "hi", "it", "ja", "ko", "nl", "pl",
    "pt", "ru", "sv", "tr", "zh",
}

ARTICLE_URL_PARAMETERS = {
    "lang",
    "language",
    "locale",
    "hl",
}


def _normalized_host(host: str | None) -> str:
    if not host:
        return ""
    try:
        return host.rstrip(".").encode("idna").decode("ascii").lower().removeprefix("www.")
    except UnicodeError:
        return ""


def canonicalize_url(value: str) -> str | None:
    try:
        parsed = urlsplit(value.strip())
        host = parsed.hostname
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not host
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        host_ascii = host.rstrip(".").encode("idna").decode("ascii").lower()
        port = parsed.port
    except (UnicodeError, ValueError):
        return None

    scheme = parsed.scheme.lower()
    if port == (80 if scheme == "http" else 443):
        port = None
    host_display = f"[{host_ascii}]" if ":" in host_ascii else host_ascii
    netloc = f"{host_display}:{port}" if port is not None else host_display
    path = parsed.path or "/"
    query = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if not key.lower().startswith("utm_") and key.lower() not in TRACKING_PARAMETERS
    ]
    query.sort()
    return urlunsplit((scheme, netloc, path, urlencode(query, doseq=True), ""))


def _normalized_text(value: object) -> str:
    return " ".join(
        re.findall(r"[a-z0-9]+", str(value or "").casefold())
    )


def _text_similarity(first: object, second: object) -> float:
    first_tokens = set(_normalized_text(first).split())
    second_tokens = set(_normalized_text(second).split())
    if not first_tokens or not second_tokens:
        return 0.0
    return len(first_tokens & second_tokens) / len(first_tokens | second_tokens)


def _article_identity(raw_url: str) -> tuple[str, str] | None:
    canonical = canonicalize_url(raw_url)
    if canonical is None:
        return None
    parsed = urlsplit(canonical)
    host = _normalized_host(parsed.hostname)
    if not host:
        return None

    segments = [
        re.sub(r"\.(?:html?|php|aspx)$", "", segment.casefold())
        for segment in parsed.path.split("/")
        if segment
    ]
    segments = [
        segment
        for segment in segments
        if segment not in LANGUAGE_PATH_SEGMENTS
        and segment not in {"amp", "print", "index"}
    ]
    normalized_path = "/" + "/".join(segments)
    return host, normalized_path


def _same_article(first: dict[str, object], second: dict[str, object]) -> bool:
    first_url = first.get("url")
    second_url = second.get("url")
    if not isinstance(first_url, str) or not isinstance(second_url, str):
        return False
    first_identity = _article_identity(first_url)
    second_identity = _article_identity(second_url)
    if first_identity is None or second_identity is None:
        return False
    if first_identity[0] != second_identity[0]:
        return False
    if first_identity[1] == "/":
        return False
    if first_identity[1] == second_identity[1]:
        return True

    first_segments = set(first_identity[1].strip("/").split("/"))
    second_segments = set(second_identity[1].strip("/").split("/"))
    common_identifiers = {
        segment
        for segment in first_segments & second_segments
        if (
            segment not in {"article", "articles", "news", "story", "stories", "post", "posts"}
            and (
                len(segment) >= 8
                or any(character.isdigit() for character in segment)
            )
        )
    }
    if common_identifiers:
        return True

    title_similarity = _text_similarity(first.get("title"), second.get("title"))
    if title_similarity >= 0.78:
        return True

    first_excerpt = str(first.get("excerpt") or first.get("snippet") or "")
    second_excerpt = str(second.get("excerpt") or second.get("snippet") or "")
    return bool(first_excerpt and second_excerpt and _text_similarity(first_excerpt, second_excerpt) >= 0.80)


def _official_source_rank(item: dict[str, object], target_url: str | None) -> tuple[int, int]:
    if not target_url:
        return (1, 0)
    raw_url = item.get("url")
    if not isinstance(raw_url, str):
        return (1, 0)
    if domain_matches_url(target_url, raw_url):
        return (0, 0)
    return (1, 0)


def deduplicate_url_items(
    items: Iterable[dict[str, object]],
    *,
    target_url: str | None = None,
) -> list[dict[str, object]]:
    deduplicated: list[dict[str, object]] = []
    indices: dict[str, int] = {}
    ordered_items = sorted(
        items,
        key=lambda item: _official_source_rank(item, target_url),
    )
    for item in ordered_items:
        raw_url = item.get("url")
        canonical = canonicalize_url(raw_url) if isinstance(raw_url, str) else None
        if canonical is None:
            continue
        current = {**item, "canonical_url": canonical}
        existing_index = indices.get(canonical)
        if existing_index is None:
            for index, existing in enumerate(deduplicated):
                if _same_article(existing, current):
                    existing_index = index
                    break
        if existing_index is None:
            indices[canonical] = len(deduplicated)
            deduplicated.append(current)
            continue

        existing = deduplicated[existing_index]
        existing_type = str(existing.get("source_type", ""))
        current_type = str(current.get("source_type", ""))
        providers = list(
            dict.fromkeys(
                provider
                for item in (existing, current)
                for provider in (
                    item.get("providers")
                    if isinstance(item.get("providers"), list)
                    else [item.get("provider")]
                )
                if isinstance(provider, str) and provider
            )
        )
        if providers:
            current["providers"] = providers
            existing["providers"] = providers
        if existing_type == "search_result" and current_type == "fetched_page":
            current["search_excerpt"] = existing.get("excerpt", "")
            current["source_type"] = "search_result_and_fetched_page"
            deduplicated[existing_index] = current
        elif existing_type == "fetched_page" and current_type == "search_result":
            existing["search_excerpt"] = current.get("excerpt", "")
            existing["source_type"] = "search_result_and_fetched_page"
    return deduplicated


def deduplicate_urls(urls: Iterable[str]) -> list[str]:
    unique_urls: list[str] = []
    seen: set[str] = set()
    for url in urls:
        canonical = canonicalize_url(url)
        if canonical is None or canonical in seen:
            continue
        seen.add(canonical)
        unique_urls.append(url)
    return unique_urls


def domain_matches_url(target_url: str, candidate_url: str | None) -> bool:
    if not candidate_url or canonicalize_url(candidate_url) is None:
        return False
    target_host = _normalized_host(urlsplit(target_url).hostname)
    candidate_host = _normalized_host(urlsplit(candidate_url).hostname)
    return bool(
        target_host
        and candidate_host
        and (
            candidate_host == target_host
            or candidate_host.endswith(f".{target_host}")
        )
    )


def text_mentions_domain(text: str, target_url: str) -> bool:
    target_host = _normalized_host(urlsplit(target_url).hostname)
    if not target_host:
        return False
    pattern = rf"(?<![\w-])(?:[\w-]+\.)*{re.escape(target_host)}(?![\w-]|\.[\w-])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def domain_evidence_is_relevant(
    target_url: str,
    *,
    source_url: str,
    title: str,
    snippet: str,
) -> bool:
    return domain_matches_url(target_url, source_url) or text_mentions_domain(
        f"{title}\n{snippet}",
        target_url,
    )


def company_evidence_is_relevant(
    company_name: str,
    *,
    title: str,
    snippet: str,
    source_url: str,
    offer_url: str | None,
) -> bool:
    if offer_url and domain_matches_url(offer_url, source_url):
        return True
    normalized_name = " ".join(company_name.split())
    if not normalized_name:
        return False
    phrase = r"\s+".join(re.escape(part) for part in normalized_name.split())
    pattern = rf"(?<!\w){phrase}(?!\w)"
    return re.search(
        pattern,
        f"{title}\n{snippet}",
        flags=re.IGNORECASE,
    ) is not None
