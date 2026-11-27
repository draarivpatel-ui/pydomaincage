"""Allowlist and strict TLS wildcard example."""
from pydomaincage import DomainCageError, match_tls_wildcard, matches_allowlist


def main() -> None:
    print("suffix_match=" + str(matches_allowlist("api.python.org", [".python.org"])).lower())
    print("confusion_match=" + str(matches_allowlist("notpython.org", ["python.org"])).lower())
    print("wildcard_match=" + str(match_tls_wildcard("*.python.org", "api.python.org")).lower())
    print("wildcard_deep=" + str(match_tls_wildcard("*.python.org", "deep.api.python.org")).lower())
    try:
        match_tls_wildcard("f*.python.org", "foo.python.org")
    except DomainCageError as error:
        print("partial_error=" + error.code)


if __name__ == "__main__":
    main()
