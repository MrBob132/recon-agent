import os

SECRET_KEY = "super-secret-key-do-not-share-1234"
JWT_SECRET = "jwt_secret_abc123"
DATABASE = os.path.join(os.path.dirname(__file__), "app.db")
DEBUG = True
UPLOAD_DIR = "/tmp/uploads"

# Third-party keys (never commit these)
STRIPE_SECRET = "sk_live_abc123fakekey"
SENDGRID_KEY = "SG.fake_key_here"
AWS_ACCESS_KEY = "AKIAFAKEKEY12345"
AWS_SECRET_KEY = "fakeAWSsecretKey/abcdefg"
