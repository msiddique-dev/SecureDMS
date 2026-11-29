"""Entry point: `python run.py` (development server on http://127.0.0.1:5000)."""
from app import auth, create_app

app = create_app()

if __name__ == "__main__":
    # Single process on purpose: session state (incl. unlocked keys) is held in memory.
    with auth.session_cleanup_worker():
        app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
