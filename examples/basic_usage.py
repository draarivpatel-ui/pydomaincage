"""Basic hostname normalization and audit example."""
from pydomaincage import DomainCageError, normalize_domain, parse_domain


def main() -> None:
    normalized = normalize_domain("münchen.de")
    print("normalized=" + normalized)

    result = parse_domain("www.python.org")
    print("www_python_org_ok=" + str(result.ok).lower())

    hostile = parse_domain("xn--pypal-4ve.com")
    print("hostile_ok=" + str(hostile.ok).lower())
    print("hostile_codes=" + ",".join(finding.code for finding in hostile.findings))

    try:
        normalize_domain("127.0.0.1")
    except DomainCageError as error:
        print("ip_error=" + error.code)


if __name__ == "__main__":
    main()
