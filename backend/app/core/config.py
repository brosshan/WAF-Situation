"""應用程式設定（Phase 1 MVP，僅本機 127.0.0.1）。"""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]  # backend/
PROJECT_ROOT = BACKEND_DIR.parent  # workspace root/
DEFAULT_DB_PATH = BACKEND_DIR / "data" / "waf_soc.db"
DEFAULT_GEOIP_DIR = BACKEND_DIR / "data" / "geoip"
DEFAULT_GEOIP_MMDB_PATH = DEFAULT_GEOIP_DIR / "dbip-city-lite.mmdb"
DEFAULT_SITES_CONFIG_PATH = PROJECT_ROOT / "configs" / "sites.yaml"


class Settings(BaseSettings):
    """環境變數與預設設定（Pydantic v2 SettingsConfigDict）。"""

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # 品牌前綴（由設定檔管理，不硬編碼於前端）
    APP_BRAND_PREFIX: str = Field(default="企業", description="頂部系統標題前綴文字")

    # 綁定位址：Phase 1 本機開發預設僅綁定 127.0.0.1，且預設關閉熱重載（OWASP A05）
    HOST: str = Field(default="127.0.0.1")
    PORT: int = Field(default=8000)
    RELOAD: bool = Field(default=False)

    # SQLite WAL 資料庫與離線 GeoIP 路徑（使用 Path，連線時以 as_posix() 處理避免 Windows 跳脫問題）
    DB_PATH: Path = Field(default=DEFAULT_DB_PATH)
    GEOIP_DIR: Path = Field(default=DEFAULT_GEOIP_DIR)
    GEOIP_MMDB_PATH: Path = Field(default=DEFAULT_GEOIP_MMDB_PATH)
    SITES_CONFIG_PATH: Path = Field(default=DEFAULT_SITES_CONFIG_PATH)

    # 外部情資自動背景同步（預設每 15 分鐘同步威脅情資 IP 名單；DB-IP 每 7 天更新一次）
    AUTO_SYNC_ENABLED: bool = Field(default=True)
    AUTO_SYNC_INTERVAL_MIN: int = Field(default=15)
    DBIP_REFRESH_DAYS: int = Field(default=7)

    # 資安新聞與重大漏洞自動背景抓取（TWISA 告警、TWCERT/CC 新聞/TVN、CISA KEV；預設每 60 分鐘）
    NEWS_SYNC_ENABLED: bool = Field(default=True, description="是否啟用資安新聞與重大漏洞自動背景抓取")
    NEWS_SYNC_INTERVAL_MIN: int = Field(
        default=60,
        ge=5,
        le=1440,
        description="資安新聞與重大漏洞自動抓取間隔（分鐘），預設 60 分鐘（每 1 小時）",
    )

    # 展示模式即時模擬事件產生器（接上真實 WAF 日誌後請於 .env 設為 false）
    DEMO_LIVE_SIMULATOR: bool = Field(default=True)
    DEMO_LIVE_INTERVAL_SEC: int = Field(default=20)

    # 資料保留（天）
    EVENT_RETENTION_DAYS: int = Field(default=30)
    HOURLY_BUCKET_RETENTION_DAYS: int = Field(default=365)

    # 即時日誌心跳延遲門檻（秒）
    LOG_HEARTBEAT_YELLOW_SEC: int = Field(default=120)  # 2 分鐘
    LOG_HEARTBEAT_RED_SEC: int = Field(default=600)  # 10 分鐘

    # 統計視窗（小時）
    DEFAULT_WINDOW_HOURS: int = Field(default=24)

    # 即時事件流 DOM 與暫停緩衝上限
    MAX_EVENT_STREAM_ITEMS: int = Field(default=100)
    MAX_PAUSE_BUFFER_ITEMS: int = Field(default=200)

    # 安全：開發期僅允許本機來源，嚴禁使用 "*"
    CORS_ORIGINS: str = Field(default="http://127.0.0.1:5173,http://localhost:5173")

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]
        return [o for o in origins if o != "*"]

    @property
    def db_posix_path(self) -> str:
        return self.DB_PATH.resolve().as_posix()


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
