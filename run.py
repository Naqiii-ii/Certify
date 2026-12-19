from dotenv import load_dotenv

# Load local environment variables before creating the Flask app.
load_dotenv()

from certify.server.app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
