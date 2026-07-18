import os
from dotenv import load_dotenv

# Load env variables
dotenv_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), ".env")
load_dotenv(dotenv_path=dotenv_path)

class Settings:
    PROJECT_NAME: str = os.getenv("PROJECT_NAME", "SENTINEL AI")
    DATABASE_URL: str = os.getenv("DATABASE_URL", "mysql+pymysql://root:@localhost:3306/sentinel_ai")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "9a6c4dfb621fe905f9024f2b96e94a86de4abce3f46fe09618b76c8c4a45749f")
    ALGORITHM: str = os.getenv("ALGORITHM", "HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

settings = Settings()
