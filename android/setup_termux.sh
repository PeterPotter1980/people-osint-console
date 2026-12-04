#!/data/data/com.termux/files/usr/bin/bash
set -e

echo "=== People OSINT Console: Android Termux Setup ==="
pkg update -y
pkg install -y python git exiftool clang libxml2 libxslt

python -m pip install --upgrade pip
pip install fastapi uvicorn httpx pydantic pipx google-genai

pipx ensurepath
export PATH="$HOME/.local/bin:$PATH"

for pkg in user-scanner holehe maigret social-analyzer h8mail waybackpy sherlock-project yt-dlp instaloader ignorant; do
  echo "Installing $pkg..."
  pipx install "$pkg" || echo "Warning: $pkg skipped or failed on this architecture"
done

echo ""
echo "Setup complete! Launching People OSINT Console on http://127.0.0.1:8765 ..."
cd "$(dirname "$0")/.."
python app.py --host 127.0.0.1 --port 8765 --no-browser
