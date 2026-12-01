// In-process COM server fixture (suite plan T20-P3, accepted against by
// T20-M4). Built by tests/surface_msvc.rs as an x64 DLL with no entry point
// and no CRT, at /Od and /O2 with /GR; it is parsed, never loaded or run.
// expected/com_server.json is its manifest.
//
// Plain C++ (no ATL): two classes, three fixture interfaces, one class
// factory per class, and the DllGetClassObject and DllCanUnloadNow exports.
// - FixtureWidget implements IFixtureWidget and IFixtureConfig, so it has two
//   vtables; the IFixtureConfig vtable reaches the shared IUnknown methods
//   through this-adjusting thunks.
// - FixtureGauge implements IFixtureGauge.
// - DllGetClassObject and every QueryInterface compare GUIDs inline, as two
//   8-byte compares (the `FIXTURE_SAME_GUID` macro), the shape section 4.6
//   labels heuristic.
// Objects are static and constant-initialized (constexpr constructors), so
// their vtable pointers are in the image at rest, at /Od as well as /O2, and
// there is no heap, no operator new, and no dynamic initializer. RTTI (/GR) is
// kept so `msvc_rtti` sees the class hierarchy. Each RTTI type descriptor
// points at `type_info`'s vftable, which only the CRT defines; with
// /NODEFAULTLIB an /ALTERNATENAME directive points that symbol at a
// stand-in table below instead.
//
// No Windows header is included: the types are declared here from the public
// COM documentation. All GUIDs are fictitious except IUnknown's and
// IClassFactory's.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned __int64 u64;
typedef long HResult;

struct Guid {
    u32 Data1;
    u16 Data2;
    u16 Data3;
    u8 Data4[8];
};

#define S_OK ((HResult)0)
#define S_FALSE ((HResult)1)
#define E_NOINTERFACE ((HResult)0x80004002u)
#define E_POINTER ((HResult)0x80004003u)
#define CLASS_E_NOAGGREGATION ((HResult)0x80040110u)
#define CLASS_E_CLASSNOTAVAILABLE ((HResult)0x80040111u)

#define FIXTURE_SAME_GUID(a, b)                                                                   \
    (reinterpret_cast<const u64 *>(&(a))[0] == reinterpret_cast<const u64 *>(&(b))[0] &&          \
     reinterpret_cast<const u64 *>(&(a))[1] == reinterpret_cast<const u64 *>(&(b))[1])

// 00000000-0000-0000-c000-000000000046
extern "C" const Guid IID_IUnknown = {0x00000000u, 0x0000u, 0x0000u,
                                      {0xc0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
// 00000001-0000-0000-c000-000000000046
extern "C" const Guid IID_IClassFactory = {
    0x00000001u, 0x0000u, 0x0000u, {0xc0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
// 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10101
extern "C" const Guid CLSID_FixtureWidget = {
    0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x01u, 0x01u}};
// 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10102
extern "C" const Guid CLSID_FixtureGauge = {
    0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x01u, 0x02u}};
// 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10201
extern "C" const Guid IID_IFixtureWidget = {
    0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x02u, 0x01u}};
// 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10202
extern "C" const Guid IID_IFixtureConfig = {
    0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x02u, 0x02u}};
// 6c1e0d3a-7b42-4f0e-9a51-3e2d00a10203
extern "C" const Guid IID_IFixtureGauge = {
    0x6c1e0d3au, 0x7b42u, 0x4f0eu, {0x9au, 0x51u, 0x3eu, 0x2du, 0x00u, 0xa1u, 0x02u, 0x03u}};

// `novtable`: no vtable is emitted for an interface itself, so the image holds
// no `_purecall` slots and needs no CRT to resolve them.
struct __declspec(novtable) IUnknown {
    virtual HResult __stdcall QueryInterface(const Guid &iid, void **out) = 0;
    virtual u32 __stdcall AddRef() = 0;
    virtual u32 __stdcall Release() = 0;
};

struct __declspec(novtable) IClassFactory : IUnknown {
    virtual HResult __stdcall CreateInstance(IUnknown *outer, const Guid &iid, void **out) = 0;
    virtual HResult __stdcall LockServer(int lock) = 0;
};

struct __declspec(novtable) IFixtureWidget : IUnknown {
    virtual HResult __stdcall SetSize(u32 width, u32 height) = 0;
    virtual HResult __stdcall GetArea(u64 *area) = 0;
};

struct __declspec(novtable) IFixtureConfig : IUnknown {
    virtual HResult __stdcall SetOption(u32 key, u32 value) = 0;
    virtual HResult __stdcall GetOption(u32 key, u32 *value) = 0;
    virtual HResult __stdcall Reset() = 0;
};

struct __declspec(novtable) IFixtureGauge : IUnknown {
    virtual HResult __stdcall Sample(u32 *value) = 0;
};

// Stand-in for `const type_info::`vftable'` (see the file comment). Nothing
// calls through it: the image is never loaded.
extern "C" const void *const fixture_type_info_vftable[2] = {nullptr, nullptr};
#pragma comment(linker, "/ALTERNATENAME:??_7type_info@@6B@=fixture_type_info_vftable")

// COM servers export these PRIVATE (no import-library entry).
#pragma comment(linker, "/EXPORT:DllGetClassObject,PRIVATE")
#pragma comment(linker, "/EXPORT:DllCanUnloadNow,PRIVATE")

static volatile long fixture_locks;

class FixtureWidget : public IFixtureWidget, public IFixtureConfig {
  public:
    constexpr FixtureWidget() : refs(1), width(0), height(0), options{0, 0, 0, 0} {}
    HResult __stdcall QueryInterface(const Guid &iid, void **out) override;
    u32 __stdcall AddRef() override;
    u32 __stdcall Release() override;
    HResult __stdcall SetSize(u32 width, u32 height) override;
    HResult __stdcall GetArea(u64 *area) override;
    HResult __stdcall SetOption(u32 key, u32 value) override;
    HResult __stdcall GetOption(u32 key, u32 *value) override;
    HResult __stdcall Reset() override;

    u32 refs;
    u32 width;
    u32 height;
    u32 options[4];
};

HResult __stdcall FixtureWidget::QueryInterface(const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    if (FIXTURE_SAME_GUID(iid, IID_IUnknown) || FIXTURE_SAME_GUID(iid, IID_IFixtureWidget)) {
        *out = static_cast<IFixtureWidget *>(this);
    } else if (FIXTURE_SAME_GUID(iid, IID_IFixtureConfig)) {
        *out = static_cast<IFixtureConfig *>(this);
    } else {
        *out = nullptr;
        return E_NOINTERFACE;
    }
    AddRef();
    return S_OK;
}

u32 __stdcall FixtureWidget::AddRef() {
    return ++refs;
}

u32 __stdcall FixtureWidget::Release() {
    return refs > 1 ? --refs : 1;
}

HResult __stdcall FixtureWidget::SetSize(u32 new_width, u32 new_height) {
    width = new_width;
    height = new_height;
    return S_OK;
}

HResult __stdcall FixtureWidget::GetArea(u64 *area) {
    if (area == nullptr) {
        return E_POINTER;
    }
    *area = static_cast<u64>(width) * height;
    return S_OK;
}

HResult __stdcall FixtureWidget::SetOption(u32 key, u32 value) {
    if (key >= 4) {
        return S_FALSE;
    }
    options[key] = value;
    return S_OK;
}

HResult __stdcall FixtureWidget::GetOption(u32 key, u32 *value) {
    if (value == nullptr || key >= 4) {
        return E_POINTER;
    }
    *value = options[key];
    return S_OK;
}

HResult __stdcall FixtureWidget::Reset() {
    width = 0;
    height = 0;
    for (u32 index = 0; index < 4; ++index) {
        options[index] = 0;
    }
    return S_OK;
}

class FixtureGauge : public IFixtureGauge {
  public:
    constexpr FixtureGauge() : refs(1), samples(0) {}
    HResult __stdcall QueryInterface(const Guid &iid, void **out) override;
    u32 __stdcall AddRef() override;
    u32 __stdcall Release() override;
    HResult __stdcall Sample(u32 *value) override;

    u32 refs;
    u32 samples;
};

HResult __stdcall FixtureGauge::QueryInterface(const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    if (FIXTURE_SAME_GUID(iid, IID_IUnknown) || FIXTURE_SAME_GUID(iid, IID_IFixtureGauge)) {
        *out = static_cast<IFixtureGauge *>(this);
        AddRef();
        return S_OK;
    }
    *out = nullptr;
    return E_NOINTERFACE;
}

u32 __stdcall FixtureGauge::AddRef() {
    return ++refs;
}

u32 __stdcall FixtureGauge::Release() {
    return refs > 1 ? --refs : 1;
}

HResult __stdcall FixtureGauge::Sample(u32 *value) {
    if (value == nullptr) {
        return E_POINTER;
    }
    *value = ++samples;
    return S_OK;
}

static FixtureWidget fixture_widget;
static FixtureGauge fixture_gauge;

class WidgetFactory : public IClassFactory {
  public:
    constexpr WidgetFactory() {}
    HResult __stdcall QueryInterface(const Guid &iid, void **out) override;
    u32 __stdcall AddRef() override;
    u32 __stdcall Release() override;
    HResult __stdcall CreateInstance(IUnknown *outer, const Guid &iid, void **out) override;
    HResult __stdcall LockServer(int lock) override;
};

HResult __stdcall WidgetFactory::QueryInterface(const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    if (FIXTURE_SAME_GUID(iid, IID_IUnknown) || FIXTURE_SAME_GUID(iid, IID_IClassFactory)) {
        *out = static_cast<IClassFactory *>(this);
        return S_OK;
    }
    *out = nullptr;
    return E_NOINTERFACE;
}

u32 __stdcall WidgetFactory::AddRef() {
    return 2;
}

u32 __stdcall WidgetFactory::Release() {
    return 1;
}

HResult __stdcall WidgetFactory::CreateInstance(IUnknown *outer, const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    *out = nullptr;
    if (outer != nullptr) {
        return CLASS_E_NOAGGREGATION;
    }
    return fixture_widget.QueryInterface(iid, out);
}

HResult __stdcall WidgetFactory::LockServer(int lock) {
    fixture_locks += lock ? 1 : -1;
    return S_OK;
}

class GaugeFactory : public IClassFactory {
  public:
    constexpr GaugeFactory() {}
    HResult __stdcall QueryInterface(const Guid &iid, void **out) override;
    u32 __stdcall AddRef() override;
    u32 __stdcall Release() override;
    HResult __stdcall CreateInstance(IUnknown *outer, const Guid &iid, void **out) override;
    HResult __stdcall LockServer(int lock) override;
};

HResult __stdcall GaugeFactory::QueryInterface(const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    if (FIXTURE_SAME_GUID(iid, IID_IUnknown) || FIXTURE_SAME_GUID(iid, IID_IClassFactory)) {
        *out = static_cast<IClassFactory *>(this);
        return S_OK;
    }
    *out = nullptr;
    return E_NOINTERFACE;
}

u32 __stdcall GaugeFactory::AddRef() {
    return 2;
}

u32 __stdcall GaugeFactory::Release() {
    return 1;
}

HResult __stdcall GaugeFactory::CreateInstance(IUnknown *outer, const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    *out = nullptr;
    if (outer != nullptr) {
        return CLASS_E_NOAGGREGATION;
    }
    return fixture_gauge.QueryInterface(iid, out);
}

HResult __stdcall GaugeFactory::LockServer(int lock) {
    fixture_locks += lock ? 2 : -2;
    return S_OK;
}

static WidgetFactory widget_factory;
static GaugeFactory gauge_factory;

extern "C" HResult __stdcall DllGetClassObject(const Guid &clsid, const Guid &iid, void **out) {
    if (out == nullptr) {
        return E_POINTER;
    }
    *out = nullptr;
    if (FIXTURE_SAME_GUID(clsid, CLSID_FixtureWidget)) {
        return widget_factory.QueryInterface(iid, out);
    }
    if (FIXTURE_SAME_GUID(clsid, CLSID_FixtureGauge)) {
        return gauge_factory.QueryInterface(iid, out);
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

extern "C" HResult __stdcall DllCanUnloadNow() {
    return fixture_locks == 0 ? S_OK : S_FALSE;
}
