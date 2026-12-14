"""Form filling for the tag sweep.

The sweep needs a form body that the application will accept: real values for
the fields a browser would see, and current-session values for tokens.  The
rules are ported from katana's automatic form fill (``pkg/utils/formfill.go``
and ``formsemantic.go``), with two deliberate differences:

* a ``select`` without ``selected`` uses its first **non-empty** option (katana
  takes the first option, which is often "Please select" with an empty value);
* there is no LLM decider: unclassified fields fall back to their placeholder
  or ``"1"``, and are reported in ``Form.unfilled``.

``parse_forms`` works on the page HTML the sweep already fetched, so values
belong to the current session instead of a crawl-time snapshot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from tia.cap.send import is_token

# katana's fixed values, kept constant so repeated sweeps submit the same data.
_FIXED_VALUES: dict[str, str] = {
    "url": "https://example.com",
    "date": "2024-01-15",
    "time": "12:00",
    "datetime": "2024-01-15T12:00",
    "month": "2024-01",
    "week": "2024-W03",
    "zip": "10001",
    "username": "tia",
    "name": "John Doe",
    "firstname": "John",
    "lastname": "Doe",
    "address": "1 Main St",
    "city": "New York",
    "state": "NY",
    "country": "US",
    "company": "Example Inc",
    "age": "30",
    "amount": "1",
    "cardnumber": "4111111111111111",
    "cardexpiry": "12/30",
    "cvv": "123",
    "ip": "127.0.0.1",
}

_SEMANTIC_TYPES: dict[str, str] = {
    "email": "email",
    "tel": "phone",
    "password": "password",
    "url": "url",
    "date": "date",
    "time": "time",
    "datetime-local": "datetime",
    "month": "month",
    "week": "week",
}

_AUTOCOMPLETE_TYPES: dict[str, str] = {
    "email": "email",
    "tel": "phone",
    "tel-national": "phone",
    "current-password": "password",
    "new-password": "password",
    "url": "url",
    "bday": "date",
    "postal-code": "zip",
    "username": "username",
    "name": "name",
    "given-name": "firstname",
    "family-name": "lastname",
    "street-address": "address",
    "address-line1": "address",
    "address-level2": "city",
    "address-level1": "state",
    "country": "country",
    "country-name": "country",
    "organization": "company",
    "cc-number": "cardnumber",
    "cc-exp": "cardexpiry",
    "cc-csc": "cvv",
}

# Ordered: compound names must match before the words they contain.
_FIELD_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("email", ("email", "mail")),
    ("password", ("password", "passwd", "pass", "pwd")),
    ("username", ("username", "uname", "login", "userid")),
    ("firstname", ("firstname", "fname", "givenname", "forename")),
    ("lastname", ("lastname", "lname", "surname", "familyname")),
    ("phone", ("phone", "telephone", "tel", "mobile", "cell")),
    ("zip", ("zip", "zipcode", "postcode", "postal", "postalcode")),
    ("date", ("date", "dob", "birthday", "birthdate")),
    ("url", ("url", "uri", "website", "homepage")),
    ("cardnumber", ("cardnumber", "ccnumber", "creditcard")),
    ("cvv", ("cvv", "cvc", "csc")),
    ("ip", ("ip", "ipaddress")),
    ("address", ("address", "street", "addr")),
    ("city", ("city", "town")),
    ("state", ("state", "province", "region")),
    ("country", ("country",)),
    ("company", ("company", "organization", "organisation")),
    ("age", ("age",)),
    ("amount", ("amount", "price", "quantity", "qty")),
    ("name", ("name", "fullname")),
]


@dataclass
class Field:
    name: str
    type: str = ""
    value: str = ""
    placeholder: str = ""
    pattern: str = ""
    autocomplete: str = ""
    min: int | None = None
    max: int | None = None
    step: int | None = None
    checked: bool = False
    selected: bool = False
    options: list[str] = field(default_factory=list)


@dataclass
class Form:
    action: str
    method: str = "GET"
    enctype: str = "application/x-www-form-urlencoded"
    fields: list[Field] = field(default_factory=list)
    filled: dict[str, str] = field(default_factory=dict)
    token_fields: list[str] = field(default_factory=list)
    unfilled: list[str] = field(default_factory=list)
    placeholders: list[str] = field(default_factory=list)


_ATTR_RE = re.compile(r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""")


def _attrs(tag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for match in _ATTR_RE.finditer(tag):
        name = match.group(1).lower()
        value = match.group(3) or match.group(4) or match.group(5) or ""
        out.setdefault(name, _unescape(value))
    return out


def _unescape(text: str) -> str:
    import html

    return html.unescape(text)


def _attr_int(attrs: dict[str, str], name: str) -> int | None:
    try:
        return int(str(attrs.get(name, "")).strip())
    except (TypeError, ValueError):
        return None


def _words(text: str) -> set[str]:
    parts: list[str] = []
    current: list[str] = []
    previous = ""
    for char in text:
        if not char.isalnum():
            if current:
                parts.append("".join(current))
                current = []
            previous = ""
            continue
        if char.isupper() and previous.islower() and current:
            parts.append("".join(current))
            current = []
        current.append(char)
        previous = char
    if current:
        parts.append("".join(current))
    words: set[str] = set()
    for index, part in enumerate(parts):
        word = part.lower()
        words.add(word)
        if index:
            words.add(parts[index - 1].lower() + word)
    return words


def _semantic(field_: Field) -> str:
    kind = _SEMANTIC_TYPES.get(field_.type.lower(), "")
    if kind:
        return kind
    if field_.autocomplete:
        tokens = field_.autocomplete.lower().split()
        if tokens and tokens[-1] in _AUTOCOMPLETE_TYPES:
            return _AUTOCOMPLETE_TYPES[tokens[-1]]
    words = _words(f"{field_.name}")
    for semantic, keywords in _FIELD_KEYWORDS:
        if any(word in words for word in keywords):
            return semantic
    return ""


def _matches(pattern: str, value: str) -> bool:
    if not pattern or not value:
        return True
    try:
        return re.fullmatch(pattern, value) is not None
    except re.error:
        return True


def _value_for(field_: Field) -> str:
    semantic = _semantic(field_)
    if semantic:
        return _FIXED_VALUES.get(semantic) or _FIXED_VALUES.get("name", "John Doe")
    if field_.placeholder:
        return field_.placeholder
    return ""


def parse_forms(html: str, page_url: str) -> list[Form]:
    """Every form a browser would submit on this page, in document order."""

    forms: list[Form] = []
    for match in re.finditer(r"<form\b[^>]*>(.*?)</form>", html, re.I | re.S):
        opening = re.match(r"<form\b[^>]*>", match.group(0), re.I)
        attrs = _attrs(opening.group(0)) if opening else {}
        action = urljoin(page_url, _unescape(attrs.get("action") or page_url))
        method = (attrs.get("method") or "GET").upper()
        enctype = attrs.get("enctype") or "application/x-www-form-urlencoded"
        form = Form(action=action, method=method, enctype=enctype)
        body = match.group(1)
        for select_match in re.finditer(r"<select\b[^>]*>(.*?)</select>", body, re.I | re.S):
            select_open = re.match(r"<select\b[^>]*>", select_match.group(0), re.I)
            select_attrs = _attrs(select_open.group(0)) if select_open else {}
            name = select_attrs.get("name", "")
            if not name:
                continue
            options: list[str] = []
            selected: str | None = None
            for option in re.finditer(r"<option\b[^>]*>", select_match.group(0), re.I):
                option_attrs = _attrs(option.group(0))
                value = option_attrs.get("value", "")
                if "selected" in option_attrs:
                    selected = value
                if value:
                    options.append(value)
            form.fields.append(
                Field(
                    name=name,
                    type="select",
                    value=selected if selected is not None else (options[0] if options else ""),
                    selected=selected is not None,
                    options=options,
                )
            )
        body = re.sub(r"<select\b[^>]*>.*?</select>", "", body, flags=re.I | re.S)
        for textarea in re.finditer(r"<textarea\b[^>]*>(.*?)</textarea>", body, re.I | re.S):
            textarea_open = re.match(r"<textarea\b[^>]*>", textarea.group(0), re.I)
            textarea_attrs = _attrs(textarea_open.group(0)) if textarea_open else {}
            name = textarea_attrs.get("name", "")
            if not name:
                continue
            form.fields.append(
                Field(
                    name=name,
                    type="textarea",
                    value=_unescape(textarea.group(1)).strip(),
                    placeholder=textarea_attrs.get("placeholder", ""),
                )
            )
        body = re.sub(r"<textarea\b[^>]*>.*?</textarea>", "", body, flags=re.I | re.S)
        for tag in re.finditer(r"<input\b[^>]*>", body, re.I):
            input_attrs = _attrs(tag.group(0))
            name = input_attrs.get("name", "")
            if not name:
                continue
            field_type = (input_attrs.get("type") or "text").lower()
            if field_type in {"submit", "button", "reset"}:
                continue
            form.fields.append(
                Field(
                    name=name,
                    type=field_type,
                    value=input_attrs.get("value", ""),
                    placeholder=input_attrs.get("placeholder", ""),
                    pattern=input_attrs.get("pattern", ""),
                    autocomplete=input_attrs.get("autocomplete", ""),
                    min=_attr_int(input_attrs, "min"),
                    max=_attr_int(input_attrs, "max"),
                    step=_attr_int(input_attrs, "step"),
                    checked="checked" in input_attrs,
                )
            )
        forms.append(form)
    return forms


def fill(form: Form, *, token_values: dict[str, str] | None = None) -> dict[str, str]:
    """Field values for one submit, tokens taken from ``token_values``."""

    tokens = token_values or {}
    values: dict[str, str] = {}
    form.token_fields = []
    form.unfilled = []
    form.placeholders = []
    for field_ in form.fields:
        name = field_.name
        kind = field_.type.lower()
        if is_token(name) or kind == "hidden" and is_token(name):
            form.token_fields.append(name)
            if name in tokens:
                values[name] = tokens[name]
            elif field_.value:
                values[name] = field_.value
            continue
        if kind == "hidden":
            if field_.value:
                values[name] = field_.value
            continue
        if kind == "select":
            choice = field_.value
            if not choice and field_.options:
                choice = field_.options[0]
            values[name] = choice
            if not choice:
                form.unfilled.append(name)
            continue
        if kind == "radio":
            if name not in values:
                values[name] = field_.value
            continue
        if kind == "checkbox":
            if field_.checked or field_.value:
                values[name] = field_.value or "on"
            continue
        if kind == "textarea":
            value = field_.value or field_.placeholder or _FIXED_VALUES["name"]
            values[name] = value
            continue
        if kind in {"color"}:
            values[name] = "#e66465"
            continue
        if kind in {"number", "range"}:
            low = field_.min if field_.min is not None else 1
            high = field_.max if field_.max is not None else 10
            step = field_.step if field_.step else 1
            number_value = low + step
            if number_value > high:
                number_value = max(low, high - step)
            values[name] = str(number_value)
            continue
        if field_.value:
            values[name] = field_.value
            continue
        value = _value_for(field_)
        if not value:
            value = "1"
            form.unfilled.append(name)
            form.placeholders.append(name)
        if not _matches(field_.pattern, value):
            if _matches(field_.pattern, "1"):
                value = "1"
            else:
                form.unfilled.append(name)
        values[name] = value
    form.filled = dict(values)
    return values


def token_fields(form: Form) -> list[str]:
    return [field_.name for field_ in form.fields if is_token(field_.name)]


def find_form(forms: list[Form], action: str) -> Form | None:
    """The form whose action is ``action`` (path and query must match)."""

    def key(url: str) -> tuple[str, str, str]:
        parts = urlsplit(url)
        return parts.scheme, parts.netloc, urlunsplit(("", "", parts.path, parts.query, ""))

    target = key(action)
    for form in forms:
        if key(form.action) == target:
            return form
    for form in forms:
        if urlsplit(form.action).path == urlsplit(action).path:
            return form
    return None


def form_page(action: str) -> str:
    """The page a form usually lives on: its action without a query string."""

    parts = urlsplit(action)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def merge_query(url: str, values: dict[str, str]) -> str:
    """Merge form fields into a URL's query, keeping existing parameters."""

    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(values)
    return urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path,
            "&".join(f"{k}={v}" for k, v in query.items()),
            parts.fragment,
        )
    )
