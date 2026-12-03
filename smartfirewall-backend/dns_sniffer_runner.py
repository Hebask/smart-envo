"""Run the DNS capture worker on a configured edge host."""

from smartfirewall import create_app


def main() -> None:
    app = create_app()
    if app.config["ENABLE_EDGE_OPERATIONS"] is not True:
        raise SystemExit("DNS capture requires ENABLE_EDGE_OPERATIONS=true")

    from smartfirewall.dns_sniffer import start_sniffer

    with app.app_context():
        start_sniffer()


if __name__ == "__main__":
    main()
