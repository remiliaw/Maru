#include <Ultralight/Ultralight.h>
#include <Ultralight/DOM.h>
#include <AppCore/AppCore.h>
#include <algorithm>
#include <cmath>
#include <bit>
#include <cstdio>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <mutex>
#include <windows.h>
#endif
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace ultralight;

#ifdef _WIN32
// AppCore resolves the installed font and face. Sharing its read-only file
// avoids a heap copy per weight when a variable font backs several styles.
static RefPtr<Buffer> map_font(const std::wstring& wide) {
  HANDLE file = CreateFileW(wide.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return nullptr;
  LARGE_INTEGER size{};
  HANDLE mapping = nullptr;
  if (GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= 64 * 1024 * 1024)
    mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
  CloseHandle(file);
  if (!mapping) return nullptr;
  void* data = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, size.QuadPart);
  CloseHandle(mapping);
  if (!data) return nullptr;
  auto buffer = Buffer::Create(data, size.QuadPart, nullptr,
                               [](void*, void* ptr) { UnmapViewOfFile(ptr); });
  if (!buffer) UnmapViewOfFile(data);
  return buffer;
}

class MappedFonts final : public FontLoader {
  FontLoader* const base = GetPlatformFontLoader();
  std::mutex lock;
  std::map<std::wstring, RefPtr<Buffer>> buffers;

 public:
  String fallback_font() const override { return base->fallback_font(); }

  String fallback_font_for_characters(const String& s, int weight, bool italic) const override {
    return base->fallback_font_for_characters(s, weight, italic);
  }

  RefPtr<FontFile> Load(const String& family, int weight, bool italic) override {
    auto font = base->Load(family, weight, italic);
    if (!font || font->is_in_memory()) return font;

    // Only use absolute paths returned by the platform loader, never CSS text.
    const auto path = font->filepath().utf16();
    if (path.length() < 4 || path.data()[1] != ':' || path.data()[2] != '\\') return font;
    std::wstring key(path.data(), path.data() + path.length());
    if (key.find(L'\0') != std::wstring::npos) return font;

    RefPtr<Buffer> buffer;
    {
      std::lock_guard guard(lock);
      auto it = buffers.find(key);
      if (it != buffers.end()) {
        buffer = it->second;
      } else {
        buffer = map_font(key);
        if (!buffer) return font;
        // Live faces retain their own reference even after cache eviction.
        if (buffers.size() >= 8) buffers.clear();
        buffers.emplace(key, buffer);
      }
    }
    auto mapped = FontFile::Create(buffer, font->face_index());
    return mapped ? mapped : font;
  }
};
#endif

// Only the two runtime resources and the current
// message's approved, decoded bitmaps are visible to the document.
class Assets final : public FileSystem {
 public:
  std::string document;
  std::map<std::string, RefPtr<Buffer>> files;
  bool FileExists(const String& path) override {
    return files.contains(path.utf8().data());
  }
  String GetFileMimeType(const String& path) override {
    return std::string(path.utf8().data()) == document ? "text/html" : "application/octet-stream";
  }
  String GetFileCharset(const String&) override { return "utf-8"; }
  RefPtr<Buffer> OpenFile(const String& path) override {
    auto it = files.find(path.utf8().data());
    if (it == files.end()) return nullptr;
    return it->second;
  }
};

static uint32_t number() {
  uint32_t n;
  if (fread(&n, 4, 1, stdin) != 1) std::exit(2);
  return n;
}

struct Region {
  uint32_t image, index;
  float x, y, w, h;
};
static_assert(sizeof(Region) == 24);

static bool allowed(int w, int h) {
  return w > 0 && h > 0 && w <= 4096 && h <= 16384 && w * h <= 12 * 1024 * 1024;
}

static int render(const RefPtr<Renderer>& renderer, Assets& assets, unsigned seq) {
  int w = number(), h = number();
  const double scale = std::bit_cast<float>(number());
  if (!(scale >= 0.5 && scale <= 8.0)) return 2;
  unsigned length = number();
  if (!allowed(w,h) || !length || length > 12 * 1024 * 1024) return 2;
  auto storage = std::make_unique<std::string>(R"(<!doctype html><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><style>::-webkit-scrollbar{display:none}html{font-family:'Noto Sans SC','Microsoft YaHei',sans-serif}</style>)");
  auto& html = *storage;
  const auto offset = html.size();
  html.resize(offset + length);
  if (fread(html.data() + offset, 1, length, stdin) != length) return 2;
  auto buffer = Buffer::Create(html.data(), html.size(), storage.get(),
      [](void* owner, void*) { delete static_cast<std::string*>(owner); });
  if (!buffer) return 3;
  storage.release(); // The engine may hold a reference beyond the view lifetime.
  const auto name = "maru-" + std::to_string(seq);
  assets.document = name + ".html";
  assets.files.emplace(assets.document, buffer);
  ViewConfig options;
  options.enable_javascript = false;
  options.allow_universal_access_from_file_urls = false;
  options.enable_images = true;
  options.is_accelerated = false;
  options.initial_device_scale = scale;
  auto session = renderer->CreateSession(false, name.c_str());
  auto view = renderer->CreateView(w, h, options, session);
  view->LoadURL(("file:///" + assets.document).c_str());
  auto draw = [&] {
    renderer->Update();
    renderer->RefreshDisplay(0);
    renderer->Render();
  };
  do {
    draw();
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  } while (!view->is_settled());

  auto doc = dom::Document::Adopt(view->GetDOMDocument());
  if (!doc) return 5;
  auto root = doc.documentElement();
  if (!root) return 5;
  // Stream tall pages in strips to avoid a second full-sized surface in
  // the renderer. Preserve CSS coordinates for links and inline images.
  const int viewport_height = h;
  int page_height = h;
  for (int pass = 0; pass < 3; ++pass) {
    // DOM dimensions (including hit regions) are CSS pixels. Only backing
    // surfaces use device pixels. Avoid growing a fractional viewport when
    // scrollWidth and clientWidth describe the same rounded CSS extent.
    const auto extent = [scale](int current, int scroll, int client) {
      if (scroll <= client) return current;
      if (scroll > 32768) return -1;
      return (std::max)(current, int(std::ceil(scroll * scale)));
    };
    int width = extent(w, root.scrollWidth(), root.clientWidth());
    int height = extent(h, root.scrollHeight(), root.clientHeight());
    if (!allowed(width, height)) return 6;
    page_height = height;
    int surface_height = (std::min)(height, (std::max)(viewport_height, 768 * 1024 / width));
    if (width == w && surface_height == h) break;
    if (pass == 2) return 6;
    w = width; h = surface_height;
    view->Resize(w, h);
    draw();
  }
  std::vector<Region> regions;
  for (auto elem : doc.querySelectorAll("a[data-maru-anchor],img[data-maru-image]")) {
    auto anchor = elem.getAttribute("data-maru-anchor");
    auto key = anchor.value_or(elem.getAttribute("data-maru-image").value_or(""));
    if (key.empty() || key.size() > 4 || key.find_first_not_of("0123456789") != std::string::npos)
      continue;
    auto rect = elem.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    regions.push_back({!anchor, static_cast<unsigned>(std::stoul(key)), float(rect.x),
                       float(rect.y), float(rect.width), float(rect.height)});
    if (regions.size() >= 672) break;
  }
  unsigned header[] = {2, unsigned(w), unsigned(page_height), unsigned(regions.size())};
  fwrite(header, sizeof(header), 1, stdout);
  fwrite(regions.data(), sizeof(Region), regions.size(), stdout);
  std::vector<unsigned char> rgba(w * 4);
  int written = 0;
  while (written < page_height) {
    int top = 0;
    if (written > 0) {
      // Overlap to absorb rounding at fractional DPI and the final scroll clamp.
      auto window = doc.defaultView();
      // Align to four CSS pixels for the common quarter-step DPI factors.
      view->surface()->ClearDirtyBounds();
      window.scrollTo(0, 4 * std::floor((written - 8) / (4 * scale)));
      // Scrolling can complete before the next display refresh. Never
      // copy the preceding strip while waiting for a new surface.
      view->set_needs_paint(true);
      draw();
      for (int retry = 0; view->surface()->dirty_bounds().IsEmpty(); ++retry) {
        if (retry >= 50) return 7;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        draw();
      }
      top = int(std::round(window.scrollY() * scale));
      // WebKit exposes a whole CSS-pixel scroll offset. Align the last
      // partial strip with the bottom edge despite fractional DPI rounding.
      if (std::abs(page_height - h - top) <= std::ceil(scale))
        top = page_height - h;
      if (top < 0 || top > written || top + h <= written) return 6;
    }
    auto bmp = static_cast<BitmapSurface*>(view->surface())->bitmap();
    if (!bmp || bmp->width() != w || bmp->height() != h ||
        bmp->format() != BitmapFormat::BGRA8_UNORM_SRGB) return 7;
    auto pixels = bmp->LockPixelsSafe();
    if (!pixels || !pixels.data()) return 7;
    while (written < page_height && written < top + h) {
      auto row = static_cast<const unsigned char*>(pixels.data()) + (written - top) * bmp->row_bytes();
      std::copy_n(row, w * 4, rgba.data());
      for (int x = 0; x < w*4; x += 4) std::swap(rgba[x], rgba[x+2]);
      if (fwrite(rgba.data(), 4, w, stdout) != unsigned(w)) return 8;
      ++written;
    }
  }
  return 0;
}

int main(int argc, char** argv) {
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  const bool reuse = argc == 2 && std::string(argv[1]) == "--reuse";
  Assets assets;
  auto disk = GetPlatformFileSystem("./assets/");
  for (auto name : {"resources/icudt67l.dat", "resources/cacert.pem"}) {
    auto resource = disk->OpenFile(name);
    if (!resource) return 3;
    assets.files.emplace(name, resource);
  }
  Config cfg;
  cfg.memory_profile = MemoryProfile::LowMemory;
  cfg.memory_cache_size = 1024 * 1024;
  cfg.override_ram_size = 256 * 1024 * 1024;
  cfg.num_renderer_threads = 1;
  cfg.page_settle_delay = 0.04;
  Platform::instance().set_config(cfg);
  Platform::instance().set_file_system(&assets);
#ifdef _WIN32
  MappedFonts fonts;
  Platform::instance().set_font_loader(&fonts);
#else
  Platform::instance().set_font_loader(GetPlatformFontLoader());
#endif
  auto renderer = Renderer::Create();

  for (unsigned seq = 1; ; ++seq) {
    uint32_t version;
    if (fread(&version, 4, 1, stdin) != 1) return seq > 1 && feof(stdin) ? 0 : 2;
    if (version != 2) return 2;
    int result = render(renderer, assets, seq);
    if (result || !reuse) return result;
    assets.files.erase(assets.document);
    renderer->Update();
    renderer->PurgeMemory();
    // A single-shot v2 helper instead signals EOF after the bitmap.
    const uint32_t ready = 3;
    if (!fwrite(&ready, 4, 1, stdout) || fflush(stdout)) return 8;
  }
}
