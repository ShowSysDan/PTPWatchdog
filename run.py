"""Entry point.

    Production:   gunicorn -c gunicorn.conf.py run:app   (see install.sh)
    Development:  FLASK_ENV=development python3 run.py
"""
import os

from dotenv import load_dotenv

load_dotenv()

from app import create_app  # noqa: E402  (after load_dotenv on purpose)

app = create_app(os.environ.get("FLASK_ENV", "default"))

if __name__ == "__main__":
    # No reloader: it would run two processes and two watchers.
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"), port=app.config["WEB_PORT"],
            threaded=True, use_reloader=False)
