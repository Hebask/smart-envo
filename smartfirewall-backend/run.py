"""Run the development API on the local machine."""

from smartfirewall import create_app


def main() -> None:
    app = create_app()
    app.run(host="127.0.0.1", port=app.config["APP_PORT"], debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
