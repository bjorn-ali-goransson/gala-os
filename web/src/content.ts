// The site's content, as data. The page (App.tsx) and llms.txt (llms.ts)
// are both built from it, so they cannot disagree. Where the facts come
// from: components are docs/ARCHITECTURE.md's subsystems, statuses are
// docs/ROADMAP.md's "Status at a glance", programs are the README's
// "What runs on gala" (the scenario names are the boot scenarios that
// check them), tooling is docs/WORKFLOW.md's "Commands".

export type Status = "works" | "building" | "planned";

export const statusLabel: Record<Status, string> = {
  works: "Works",
  building: "In progress",
  planned: "Planned",
};

// ---------------------------------------------------------------------------
// Components

export type Component = {
  name: string;
  /** Where it lives in the repository. */
  path?: string;
  status: Status;
  what: string;
};

export type ComponentGroup = {
  id: string;
  title: string;
  intro: string;
  items: Component[];
};

export const componentGroups: ComponentGroup[] = [
  {
    id: "core",
    title: "The kernel core",
    intro:
      "gala's own design, owing nothing to Windows. Everything above it is built on these pieces, and they are free to change.",
    items: [
      {
        name: "Boot",
        path: "kernel/src/boot",
        status: "works",
        what: "Limine loads the kernel from a hybrid image that starts on UEFI and BIOS PCs, from a CD, a disk or a USB stick, and by UEFI on ARM64; the installer puts gala onto a disk that then boots by itself.",
      },
      {
        name: "The architecture seam",
        path: "kernel/src/arch",
        status: "works",
        what: "Everything processor-specific sits behind one interface: x86_64, and aarch64, which boots to a desktop on QEMU's virt machine and runs ARM64, x64 and 32-bit x86 Windows programs and Linux ones there. Real ARM64 boards are next.",
      },
      {
        name: "Memory",
        path: "kernel/src/mm",
        status: "works",
        what: "Physical frames, page tables, address spaces with demand-zero paging, guard pages and copy-on-write. Every allocation can fail without the kernel panicking.",
      },
      {
        name: "Threads and processors",
        path: "kernel/src/sched",
        status: "works",
        what: "Kernel stacks, context switches and the scheduler, on every CPU, with priorities and affinity as Windows programs set them.",
      },
      {
        name: "One clock",
        status: "works",
        what: "The CPU's counter is calibrated against a reference timer and checked against the real-time clock, so the whole system agrees on the time.",
      },
      {
        name: "Kernel handover",
        path: "kernel/src/handover",
        status: "works",
        what: "The running kernel hands the machine to a new kernel image without a reboot, a newer build included, and the programs keep running: blocked threads are reissued, open TCP and UDP connections survive, a desktop's windows stay where they were with their pixels, messages in flight and keys held, a Command Prompt keeps what it shows and what was being typed, the registry keys programs hold stay open, their change notifications pending, the clipboard keeps what was copied, a sandbox's own window stations and desktops stay with their windows, remote assistance goes on with the helper still seeing and controlling the desktop, a window's composition layers stay over what its program painted, the taskbar's network icon stays connected with the programs watching Wi-Fi still told of every change, and on a virtio-gpu the screen keeps its picture through it. Linux programs come across too, with their open files, pipes and memfds and what is in them, the files they map into memory (a dynamically linked program's libraries among them), TCP listeners and connections with their bytes in flight, pseudo-terminals with what was typed and the shell's controlling terminal, unix sockets (those named by a path with their socket files) with their queued messages and the descriptors in flight, epoll sets, inotify watches with the events not read yet, timers, signals, children and the pidfds watching them: a call one was blocked in is made again, keeping its deadline. Only the updater may ask for a handover, and only to the release it staged.",
      },
      {
        name: "Handover of everything else",
        status: "planned",
        what: "A Linux program's windows, jobs, pipe and completion-port requests in flight, IPv6 and raw sockets. While a program uses one of these, a handover refuses and says why.",
      },
      {
        name: "Signed system images",
        path: "kernel/src/trust",
        status: "works",
        what: "Every boot file is checked against its hash, an Ed25519-signed manifest is checked by the kernel and before every handover, and a rollback floor refuses older images. The releases on the update feed are signed with one release key, which their kernels trust, and numbered in order; each release carries both machines' files, x86_64's and aarch64's, under one number. The images offered for download, x86_64's and aarch64's, are the feed's latest release, signed and numbered the same way.",
      },
      {
        name: "Over-the-air updates",
        status: "building",
        what: "Every release is published to a signed update feed (TUF metadata, Ed25519 keys) at updates.gala-os.com. gala system update fetches a newer release and checks it against the feed's signatures, then the kernel checks it against the release key and the rollback floor, takes its new kernel by a handover with the programs running, and keeps the new floor only once the new release has checked itself. Each release carries x86_64's and aarch64's files under one number, and each machine fetches only its own, and only the files it does not hold already: its own release is never downloaded again. The images for download, on both machines, are the feed's latest release, carrying its root and address, so gala installed from one finds itself current from its first boot and finds each new release. On an installed disk, on either machine, it writes the whole new release (kernel, system DLLs, programs, boot loader) beside the old one, each file checked against the signed manifest, and after the handover switches the boot loader to it in one write that a power cut leaves either old or new, so the next start runs the new release whole. Programs already running keep the old release's DLLs until then. A machine with its desktop open takes the release by a handover by itself, its windows and Command Prompts carried; while a program holds what a handover cannot carry yet (a job object, say), the release stays staged and the installed one runs. Nothing runs the update by itself on a schedule yet.",
      },
      {
        name: "Secure Boot",
        status: "planned",
        what: "The chain of trust started from the firmware's own keys.",
      },
      {
        name: "In a web browser",
        path: "kernel/src/web",
        status: "building",
        what: "A third platform beside bare metal and Linux: the kernel compiled to WebAssembly, one Web Worker per processor with programs' threads taking turns on them by gala's own scheduler (JSPI; one Worker per thread where the browser lacks it), the desktop drawn on a canvas and Windows programs run by an x86-64 interpreter, their hot code translated to WebAssembly and compiled by a Worker of its own while the program goes on interpreted. Linux programs run there too, through the same interpreter: static and glibc ones, forks and threads, each test's output matching real Linux's. Programs' sockets reach each other over the tab's own loopback (127.0.0.1 and ::1), with no route off the machine; their HTTP requests go out through the browser's fetch, except those to this machine, which go to its own sockets. Nginx runs there when the visitor chooses its tile in the start menu, a package the page downloads then and checks against its list of files, and its page opens in a tab of the browser itself: the page's service worker carries the tab's requests to Nginx over gala's loopback. Its Command Prompt has BusyBox's commands (busybox-w32), ls, grep, sed, sh and the rest, piped into each other. It runs on this site; making programs fast there is under way.",
      },
    ],
  },
  {
    id: "hardware",
    title: "Hardware and devices",
    intro:
      "gala drives the machine with its own drivers, on x86_64 and ARM64; no Windows or Linux driver runs underneath. Each of these is tested in QEMU on every commit; physical PCs are the next step.",
    items: [
      {
        name: "Files and disk",
        path: "kernel/src/fs, kernel/src/disk",
        status: "works",
        what: "C: as a case-insensitive file system with Windows' share modes, kept on a virtio, NVMe or AHCI disk as a log that is replayed at the next boot, written back lazily; every disk the machine has is driven and named as Windows names it.",
      },
      {
        name: "Networking",
        path: "kernel/src/net",
        status: "works",
        what: "A virtio network card and USB Ethernet adapters (CDC-ECM or NCM), several at once, and a TCP/IP stack (smoltcp), with loopback. TCP and UDP, IPv4 and the IPv6 loopback; the address static or from DHCP.",
      },
      {
        name: "Wi-Fi",
        path: "kernel/src/nt/wlan, kernel/wpa",
        status: "building",
        what: "Windows' Wi-Fi API (wlanapi), gala wifi and the taskbar's network flyout. Scanning, association and the WPA2 and WPA3 handshakes run over real 802.11 frames against simulated access points, and a change of network can be a trial that goes back to the previous network by itself if the new one does not work. A driver for a real Wi-Fi card is next.",
      },
      {
        name: "USB",
        path: "kernel/src/usb",
        status: "building",
        what: "gala's own xHCI driver, every controller of the machine, driven by its interrupts, and the devices on it, on its ports or behind USB 2.0 and USB 3 hubs: keyboards, mice, tablets and touch screens (HID), Ethernet adapters (CDC-ECM and NCM), serial adapters (CDC-ACM and FTDI) and USB sticks (Bulk-Only mass storage, which the hardware report writes to), plugged in and unplugged while gala runs. USB sticks as disks come next.",
      },
      {
        name: "Screen and input",
        path: "kernel/src/display",
        status: "works",
        what: "The firmware's framebuffer in whatever pixel format and size it comes (32-, 24- and 16-bit pixels, 800x600 to 4K), or a virtio-gpu, scaled as Windows would scale it (100 to 200%, chosen from the panel's size, and changed with gala display scale): programs that do not know about scaling are drawn larger, the others draw at the screen's DPI. A PS/2 or USB keyboard and mouse, a tablet, and a touch screen whose contacts programs get as Windows' pointer and touch messages.",
      },
      {
        name: "DMA protection (IOMMU)",
        path: "kernel/src/iommu",
        status: "building",
        what: "AMD's IOMMU (AMD-Vi), found through the firmware's tables and turned on at boot. Each virtio device (disk, network, screen, the event console) and each AHCI, NVMe and USB controller gets an address space of its own that holds only the memory its driver gave it, so the device cannot read or write anything else; devices behind a PCI bridge are recognised by the id the bridge gives their requests. An access outside it is stopped, and the IOMMU's interrupt has it logged as a fault at once. The same devices' interrupts go through a table of their own too, so a device can raise only the interrupts the kernel gave it, and any other message it sends is refused. Intel's VT-d is not supported yet.",
      },
      {
        name: "AMD GPUs for AI",
        path: "kernel/src/gpu",
        status: "building",
        what: "gala's own driver for AMD's RDNA 4 cards (the Radeon AI PRO R9700, 32 GB), for computing only: Mesa's RADV Vulkan driver on top, so llama.cpp generates an LLM's tokens on the card, for Windows and Linux programs alike. It is ported from the open parts of Linux's amdgpu driver and built on one card passed through to a gala virtual machine, its results compared with Linux's on the same card. Done with no card: RADV runs under the Linux personality and compiles a compute shader with ACO, first on Mesa's drm-shim and now on gala's own kernel: the kernel speaks amdgpu's interface on /dev/dri/renderD128, so Ubuntu's unmodified libdrm and RADV find a simulated RDNA 4 (gfx1201) device there, with GPU memory, address spaces, submissions (to one ring or to several at once) and sync objects (an eventfd told when one signals) checked as Linux checks them and the same output as on Linux. gala also builds RADV itself from Mesa's source, without LLVM, and its build gives the same output. Windows programs reach the same device as \\\\.\\Gpu0, amdgpu's calls with handles in place of Linux's file descriptors, for the Mesa driver gala builds for Windows; one security descriptor decides who may open the device from either side (a standard user may, a low-integrity program may not). That driver, RADV built for Windows with gala's own winsys, finds the device, creates it, compiles a compute shader and submits a dispatch there, with the same output as on Linux, and presents to a window: a Vulkan program's swapchain reaches its window through GDI, checked on the screen (black on the simulated device, which runs nothing, and in colour with lavapipe in RADV's place). The parsers of the card's discovery table and of AMD's firmware files, and the encoders of its command packets and page tables, are written and tested against the real firmware files. And the software above the driver already generates tokens: llama.cpp's Vulkan backend, with Mesa's lavapipe (Vulkan on the CPU) in the card's place, writes a small model's story word for word as on Linux, from a Linux program and from a Windows one (llama.cpp built for Windows by gala, on lavapipe for Windows): the same words; on the card RADV takes lavapipe's place and the tests stay. The kernel pieces it stands on are in place and tested without a card: PCI Express's extended configuration space, a card's 32 GB of memory mapped whole, write-combining mappings, MSI-X interrupts and AMD's IOMMU.",
      },
      {
        name: "Serial ports",
        path: "kernel/src/nt/serial",
        status: "building",
        what: "Windows' serial API over a PC's second 16550 UART (COM2) and over USB serial adapters, CDC-ACM and FTDI, each a COM port from COM3 that comes and goes as it is plugged in and out: the line's settings, the timeouts, the modem lines, XON/XOFF flow control, the events a program waits for and overlapped requests; SetupAPI lists the ports as Windows does. Linux programs reach the same ports as /dev/ttyS1, /dev/ttyUSB0 and /dev/ttyACM0, with termios.",
      },
      {
        name: "Sound",
        path: "kernel/src/sound",
        status: "building",
        what: "A virtio sound card's playback and capture streams, and WASAPI on top: programs play and record through COM's MMDevice API and IAudioClient in shared mode, and the kernel mixes every program onto the card. A tone played in a test, and two programs playing at once, are checked sample for sample. winmm's waveOut and DirectSound come next.",
      },
      {
        name: "Power (ACPI)",
        path: "kernel/aml, kernel/src/acpi",
        status: "building",
        what: "gala's own interpreter of the firmware's ACPI tables (AML), written from the specification: it routes PCI interrupts, turns the machine off and restarts it as Windows' ExitWindowsEx asks, and shuts down when the power button is pressed, as Windows does by default, on PCs and on ARM machines alike. It drives a laptop's embedded controller, which its battery, charger, lid and brightness keys sit behind; programs read the battery through GetSystemPowerStatus and set the screen's brightness through the LCD device, as on Windows, and the taskbar shows the battery's charge and time left. On PCs it sleeps when the lid closes, the sleep button is pressed or a program calls SetSuspendState, and wakes with its programs, their timers and network connections carrying on and the desktop drawn again; programs are told before and after, as Windows tells them. It wakes by the power button, the lid or a key, as the firmware says each can, and at the time a program's wake timer asks (SetWaitableTimer); it says what woke it, and tells programs a person is back at the first key or click; a wake that does not finish is told by the next boot, with how far it got. A device whose driver cannot come back keeps the machine awake, and gala says which. Sleep on ARM machines comes next.",
      },
      {
        name: "Kiosk mode",
        path: "kernel/src/nt/kiosk.rs",
        status: "works",
        what: "gala kiosk shows one program full screen with no taskbar, holds back the system's key combinations, restarts the program when it ends and ends it when it stops responding: for kiosks, signage and robots.",
      },
    ],
  },
  {
    id: "nt",
    title: "The Windows personality",
    intro:
      "This layer makes programs believe they are on Windows 11. It reproduces what programs can observe at the system call boundary, and nothing of Windows' internals.",
    items: [
      {
        name: "The NT layer",
        path: "kernel/src/nt",
        status: "works",
        what: "Windows' system calls on top of the core: objects and handles, processes, threads and jobs, virtual memory and sections, files and pipes, waits and timers, consoles.",
      },
      {
        name: "Clean-room system DLLs",
        path: "user/<dll>",
        status: "works",
        what: "ntdll, kernel32, user32, gdi32, ws2_32, ole32, shell32, crypt32 and more than eighty others, written from documentation. Programs load the libraries they expect.",
      },
      {
        name: "Registry",
        status: "works",
        what: "Keys, values, notifications and access checks, seeded at boot and kept on disk.",
      },
      {
        name: "Security",
        status: "works",
        what: "Access tokens, security descriptors with Windows' defaults on the system's files and keys, access checks on every open, UAC elevation, LSA logons, user profiles, sessions, integrity levels.",
      },
      {
        name: "Services",
        status: "works",
        what: "A service control manager: services start at boot, are restarted when they die, and answer their installers' calls.",
      },
      {
        name: "TLS and HTTP",
        path: "user/schannel, user/winhttp",
        status: "works",
        what: "Schannel with TLS 1.2 and 1.3, client and server, plus winhttp, wininet and the certificate chain engine.",
      },
      {
        name: "32-bit programs (WOW64)",
        path: "user/wow64",
        status: "works",
        what: "x86 programs run as on 64-bit Windows, through a 32-bit ntdll, kernel32, C runtime, user32 and gdi32.",
      },
      {
        name: "Graphics in software",
        path: "user/d2d1, user/mesa",
        status: "works",
        what: "GDI, Direct2D's shapes and WIC's images drawn in software, OpenGL and Vulkan on Mesa's llvmpipe and lavapipe, shown through a virtio-gpu.",
      },
      {
        name: "Direct3D 9 to 12",
        status: "building",
        what: "Direct3D over Vulkan through DXVK and vkd3d-proton, in software first. Direct3D 11 works through DXVK on lavapipe: a device and a swap chain clear, copy and present into a window on the desktop, and one device can hand a texture to another the way Office draws its panes. Drawing with shaders comes next, then Direct3D 9, 10 and 12.",
      },
      {
        name: "GPU acceleration",
        status: "planned",
        what: "Drawing and presenting on a real or virtual graphics card instead of the processor.",
      },
    ],
  },
  {
    id: "linux",
    title: "The Linux personality",
    intro:
      "A second system call layer on the same core. Linux programs run beside Windows ones and share the same files, scheduler and screen.",
    items: [
      {
        name: "Linux system calls",
        path: "kernel/src/lx",
        status: "works",
        what: "Static and dynamically linked (glibc) programs: fork and exec, signals, threads and futexes, epoll, TCP and Unix sockets, shared memory and memfd. Each test's output must match real Linux.",
      },
      {
        name: "The rest of Linux",
        status: "planned",
        what: "Job control (stopping and continuing, process groups), vfork, ptys, /proc, and Linux's hard and symbolic links seen from Windows programs.",
      },
      {
        name: "A Wayland server",
        status: "works",
        what: "Built into the kernel. GTK programs such as GIMP and Inkscape open their windows on the same desktop as Windows programs.",
      },
      {
        name: "X11 through Xwayland",
        status: "works",
        what: "Older X11 programs run through a rootless Xwayland, with gala as the window manager.",
      },
      {
        name: "Distributions, WSL-style",
        path: "user/wsl",
        status: "works",
        what: "Ubuntu roots in the start menu, wsl.exe, and \\\\wsl.localhost paths visible to every Windows program.",
      },
    ],
  },
  {
    id: "desktop",
    title: "shasha, the desktop",
    intro:
      "shasha (Arabic for “screen”) is gala's graphical shell. Everything it does can also be done with the gala command, and a server never starts it.",
    items: [
      {
        name: "Compositor and shell",
        status: "works",
        what: "Windows, a taskbar, a start menu with search whose tiles start their programs with arguments and in the folder Windows shortcuts give them (Command Prompt in the user's own folder), snapping, wallpapers, UI Automation for testers and screen readers.",
      },
      {
        name: "Task manager",
        path: "user/taskmgr",
        status: "works",
        what: "One list for Windows and Linux processes alike, Linux ones grouped by distribution, with CPU, memory, performance graphs and “Not responding”, an End task button that works on either kind, a Statistics view with every thread's percentiles and what it is waiting on, and a Copy button that puts a view on the clipboard as text.",
      },
      {
        name: "The gala command, as tools for AI",
        path: "user/gala",
        status: "building",
        what: "Every command described once, which gives the command line, its help and an MCP server: gala mcp lets an AI client call the commands that read (windows, processes, packages, gap reports). The ones that change the machine come next, each confirmed by gala itself.",
      },
      {
        name: "The installer",
        path: "user/installer, user/gala",
        status: "building",
        what: "gala setup, the graphical installer that the start menu's “Install gala” opens through UAC, and unattended installs from an answer file put gala onto a whole disk, erasing it, whichever of the machine's disks it is, and the disk then boots gala by itself. Tested in virtual machines on x86_64 and aarch64, not yet on a physical PC; installing beside Windows comes later.",
      },
      {
        name: "Inspecting a process",
        status: "planned",
        what: "A process's threads with their stacks, its open handles, and a dump file, from the task manager.",
      },
      {
        name: "File explorer",
        path: "user/explorer",
        status: "works",
        what: "One tree for the Windows drives and each Linux distribution, with search, copy, paste, rename, delete, properties with Linux permissions, and folders that update live.",
      },
      {
        name: "Recycle Bin and file dialogs",
        status: "planned",
        what: "The Desktop folder and the Recycle Bin, context menus, the Open and Save dialogs programs use, drag and drop with progress, and thumbnails.",
      },
      {
        name: "Consoles and remote shells",
        path: "user/conhost, user/cmd",
        status: "works",
        what: "gala's conhost.exe and cmd.exe: console windows on the desktop, the Command Prompt's interactive prompt (cd, dir, set, type, programs, pipelines), pseudo consoles for SSH logins, and a console window for a program that is already running (gala console attach).",
      },
      {
        name: "Sessions",
        status: "works",
        what: "Services in session 0 and users in their own, as on Windows: each session with its own desktop, window stations and named objects, SSH logins, and the screen switched between sessions.",
      },
      {
        name: "Remote desktop",
        path: "user/rdpsrv",
        status: "building",
        what: "gala's RDP server: each user gets their own session over Remote Desktop, with network level authentication, the desktop (sent compressed, and only when it changes), the keyboard and the mouse, and a reconnect finds the session as it was left. Windows' own Remote Desktop Connection (mstsc) and FreeRDP connect today; the Windows App on other systems is next, then a session manager and sessions carried across a handover.",
      },
      {
        name: "Sharing with a browser",
        path: "galavm",
        status: "works",
        what: "gala's own virtual machine program lets one person in from a web page: you send them a link, they send a text back, and each types the six digits the other reads out. The two computers then talk directly over WebRTC, with no server and no relay between them; where their networks do not allow that, both are told. While they are in, the window's title says so.",
      },
      {
        name: "Remote sessions from a browser",
        path: "user/galaremote, user/webrtc, web/connect",
        status: "works",
        what: "Someone helps you from any browser, on your own screen: gala remote allow, run by an administrator in a console, shows a QR code; they open it on gala-os.com/connect, which reaches gala directly over WebRTC with no server in between, and type the six-digit code gala shows. Once you press Y and they log on with an account of this computer, they see and control your screen as it is, beside your own keyboard and mouse. While they are connected an amber banner at the top of the screen names them, and its End button ends it at once; they cannot answer a UAC prompt. One port is opened on the router (PCP or NAT-PMP) and closed again at the end. Behind a router that maps no ports, or the provider's carrier-grade NAT, gala says so: a relay for those networks is next, then a start menu tile.",
      },
    ],
  },
];

// ---------------------------------------------------------------------------
// Current focus

export type Step = { label: string; status: Status; detail?: string };

export type Focus = {
  id: string;
  title: string;
  lede: string;
  steps: Step[];
};

export const focus: Focus[] = [
  {
    id: "office",
    title: "Microsoft Office",
    lede: "Word, Excel and PowerPoint as Microsoft ships them through Click-to-Run, then the new Outlook. Before any work started, every DLL and function the three apps import was surveyed and ranked against what gala has. That survey sets the order of the work.",
    steps: [
      {
        label: "Survey what Office imports",
        status: "works",
        detail: "1486 files, ranked against gala",
      },
      {
        label: "Install with Microsoft's own installer",
        status: "works",
        detail: "Click-to-Run onto gala's disk",
      },
      {
        label: "Word and Excel start",
        status: "works",
        detail: "their processes load and run",
      },
      {
        label: "Word and Excel windows",
        status: "building",
        detail: "Word's frame and its dialog are on screen; the dialog's own picture is still not carried onto it",
      },
      {
        label: "Shapes and images",
        status: "works",
        detail: "Direct2D and WIC in software",
      },
      {
        label: "Text in Direct2D",
        status: "building",
        detail: "through DirectWrite",
      },
      {
        label: "Direct3D 11 in software",
        status: "building",
        detail: "DXVK over Mesa's lavapipe presents and shares textures; shaders next",
      },
      {
        label: "The new Outlook",
        status: "planned",
        detail: "WebView2 and MSIX packages",
      },
    ],
  },
  {
    id: "arm",
    title: "ARM64",
    lede: "Moving gala to a second processor architecture. Because everything processor-specific already sat behind one seam, this is a port and not a rewrite. The aarch64 kernel boots to a desktop on QEMU's virt machine, where Windows programs for ARM64, x64 and x86 and Linux programs run.",
    steps: [
      {
        label: "Boot, page tables, exceptions",
        status: "works",
        detail: "its own tables, faults reported",
      },
      {
        label: "Interrupts, timer, threads",
        status: "works",
        detail: "GICv3, the generic timer, scheduler",
      },
      {
        label: "The second CPU",
        status: "works",
        detail: "IPIs and TLB flushes",
      },
      {
        label: "PCI, disk and network",
        status: "works",
        detail: "virtio over ECAM, both ways",
      },
      {
        label: "The clock",
        status: "works",
        detail: "checked against the PL031 RTC",
      },
      {
        label: "The page file",
        status: "planned",
        detail: "none yet: its page tables do not record writes, which paging out needs",
      },
      {
        label: "User mode",
        status: "building",
        detail: "186 x64 test programs and 50 Linux ones pass as ARM64 builds",
      },
      {
        label: "x64 programs on ARM",
        status: "building",
        detail: "73 x64 test programs and 41 32-bit x86 ones run on ARM64, translated by the kernel's JIT, chained block to block and kept right when code changes, with its interpreter for the rest",
      },
      {
        label: "The desktop",
        status: "works",
        detail: "GTK, GIMP and Inkscape, and a distribution's desktop",
      },
      {
        label: "Real ARM64 hardware",
        status: "planned",
        detail: "a board booted by UEFI",
      },
    ],
  },
];

// ---------------------------------------------------------------------------
// What runs

export type Program = {
  name: string;
  version?: string;
  what: string;
  scenarios: string[];
};

export const windowsPrograms: Program[] = [
  {
    name: "Chromium",
    what: "an unmodified build opens its window, takes input, exposes its accessibility tree and answers ChromeDriver",
    scenarios: ["chromium_window", "chromium_uia", "chromium_driver"],
  },
  {
    name: "Java",
    version: "JDK 21",
    what: "the HotSpot VM compiles and runs a program, and serves HTTP",
    scenarios: ["java_hello", "java_http"],
  },
  {
    name: ".NET",
    version: "8",
    what: "C# on the JIT and the garbage collector",
    scenarios: ["dotnet_hello"],
  },
  {
    name: "Python",
    version: "3.13",
    what: "pip installs over HTTPS; asyncio, multiprocessing and numpy",
    scenarios: ["python_pip", "python_async", "python_mp", "python_numpy"],
  },
  {
    name: "PostgreSQL",
    version: "17",
    what: "initdb, then the server answering the host's psql",
    scenarios: ["postgres"],
  },
  {
    name: "OpenSSH",
    version: "9.8",
    what: "key and password logins, an interactive shell, sftp",
    scenarios: ["sshd_login", "sshd_shell", "sshd_sftp"],
  },
  {
    name: "Nginx",
    version: "1.30",
    what: "master and worker processes, HTTPS with OpenSSL; in the browser too, its page opened in a tab",
    scenarios: ["nginx_master", "nginx_tls"],
  },
  {
    name: "Go",
    version: "1.24",
    what: "goroutines, garbage collection, child processes, net/http",
    scenarios: ["go_goroutines", "go_gc", "go_http"],
  },
  {
    name: "PowerShell",
    version: "7.4",
    what: "runs a command and prints its version table",
    scenarios: ["pwsh_hello"],
  },
  {
    name: "TinyCC",
    what: "compiles C on gala, then compiles itself",
    scenarios: ["tcc", "tcc_self"],
  },
  {
    name: "SQLite",
    what: "compiled on gala; two processes writing one database",
    scenarios: ["sqlite"],
  },
  {
    name: "Lua",
    version: "5.4",
    what: "built on gala by its own makefile",
    scenarios: ["lua"],
  },
  {
    name: "Caddy",
    version: "2.8",
    what: "serves a site to the host",
    scenarios: ["caddy_http"],
  },
  {
    name: "FileZilla Server",
    version: "1.12",
    what: "makes its certificates and serves FTP over TLS",
    scenarios: ["filezilla_server"],
  },
  {
    name: "FlaUI",
    version: "5.0",
    what: "drives another program's window through UI Automation",
    scenarios: ["flaui_test"],
  },
  {
    name: "busybox-w32",
    what: "shell scripts, file tools, make; in the browser too, its commands at the Command Prompt",
    scenarios: ["busybox_script", "tcc_make", "busybox_cmd"],
  },
];

export const linuxPrograms: Program[] = [
  {
    name: "GIMP",
    version: "3.2",
    what: "opens an image, inverts it, exports a file identical to the one real Linux writes",
    scenarios: ["lx_gimp"],
  },
  {
    name: "Inkscape",
    version: "1.4",
    what: "draws an SVG on its canvas and renders it to the same PNG as real Linux",
    scenarios: ["lx_inkscape"],
  },
  {
    name: "GTK 3 programs",
    what: "windows drawn and clicked, under Wayland and under X11",
    scenarios: ["lx_gtk", "lx_gtk_x11"],
  },
  {
    name: "xterm",
    what: "an X11 terminal on a pseudo terminal, through Xwayland",
    scenarios: ["lx_xterm"],
  },
  {
    name: "busybox",
    what: "the shell and its tools; httpd serving wget",
    scenarios: ["lx_busybox", "lx_httpd"],
  },
];

// ---------------------------------------------------------------------------
// What gala can do that an ordinary system cannot. From ROADMAP R2-R9 and
// SN, ARCHITECTURE "Kernel handover", "Deterministic simulation", "Live
// mocking", "Fault injection", and WORKFLOW "Machine snapshots".

export type Capability = {
  id: string;
  name: string;
  status: Status;
  what: string;
  how: string;
  /** The boot scenarios (or commands) that hold it to account. */
  proof?: string[];
};

/** The large ones: running state that outlives its kernel or its machine. */
export const liveCapabilities: Capability[] = [
  {
    id: "handover",
    name: "Replace the kernel without a reboot",
    status: "works",
    what: "The running kernel hands the machine to a new kernel image, without the firmware or the bootloader, and the programs carry on: their memory stays where it is, threads blocked in waits and I/O are reissued, and open TCP and UDP connections survive.",
    how: "Every thread is stopped at a quiescent point and the kernel's state is written as a versioned record. The new kernel can be a newer build with a different state format; what it cannot carry yet makes the handover refuse with the reason, never half-happen.",
    proof: ["handover_k32", "handover_lx", "handover_lx_map", "handover_lx_tcp_host", "handover_lx_httpd", "handover_lx_pty", "handover_lx_pid", "handover_lx_unix", "handover_lx_inotify", "handover_upgrade", "handover_net", "handover_desk", "handover_desk_console", "handover_desk_assist", "handover_desk_altdesk", "handover_desk_layers", "handover_desk_virtio", "wifi_handover", "update_desktop"],
  },
  {
    id: "snapshot",
    name: "Save a whole machine, resume it in seconds",
    status: "works",
    what: "A running machine is saved when a chosen line appears in its log and resumed from there, as often as wanted. One snapshot can be resumed twice to try two fixes from the same state.",
    how: "The Office install takes 28 minutes to reach the step that fails. Saved there, it resumes in 3 seconds and reaches the end 21 seconds later. A snapshot only resumes on the build it was taken with, and every difference is named.",
    proof: ["snapshot_machine"],
  },
  {
    id: "hotswap",
    name: "Hot-swap DLLs and the kernel into a running machine",
    status: "works",
    what: "A fix to a DLL or to the kernel is patched into a resumed snapshot, into every process that has it loaded, without starting over.",
    how: "The old and new builds are compared function by function. Every program thread is stopped, no changed function may be on any thread's stack, the new code is mapped beside the old and each old entry jumps to its new version. Anything unsafe is refused with the reason. It is a development tool: a hot-swapped run is never counted as a pass.",
    proof: ["hotswap_machine", "hotswap_stack", "hotswap_wow64"],
  },
  {
    id: "live-update",
    name: "Live update of the whole system",
    status: "planned",
    what: "A running gala serving SSH and Nginx updates its system image as well as its kernel, and every connection and session goes on.",
    how: "The kernel half is the handover above. What it adds: carrying jobs, pipes in mid-request and pseudo consoles across a handover, and restarting user-mode processes one at a time onto a new system image.",
  },
  {
    id: "freeze",
    name: "Freeze a program and move it to another machine",
    status: "planned",
    what: "gala snapshot freezes one program and its children; gala restore starts it again, here or, exported as one file, on another machine, where its windows open on the new desktop.",
    how: "A program snapshot is the handover's record cut down to one process tree: its memory, threads, handles, windows and sockets. Exports are signed and encrypted to their target, since a program's memory holds its secrets.",
  },
];

/** The ones that make bugs reproducible instead of rare. */
export const debugCapabilities: Capability[] = [
  {
    id: "sim",
    name: "Deterministic simulation",
    status: "works",
    what: "One thread runs at a time, a seeded random choice picks which, and time is virtual. A race that shows up once repeats every time from its seed.",
    how: "The approach FoundationDB and TigerBeetle use, applied to Windows programs in gala-um.",
    proof: ["cargo xtask sim-test"],
  },
  {
    id: "replay",
    name: "Record, replay and control the clock",
    status: "works",
    what: "A run's boot time, clock readings and random numbers are recorded and played back. The clock can be set and moved while programs run, their timers following it, and the disk can be made slow on purpose.",
    how: "Wrappers at the device and service boundaries (the clock, the random source, the disk), so a test can put the system in a state that is hard to reach for real.",
    proof: ["cargo xtask replay-test"],
  },
  {
    id: "faults",
    name: "Fault injection",
    status: "works",
    what: "Memory allocations, physical pages, disk requests, network sends and page-file writes fail on purpose, every nth time or at random from a seed.",
    how: "Every allocation in the kernel can fail, so every failure path is exercised rather than trusted.",
    proof: ["cargo xtask fault-test"],
  },
  {
    id: "ledger",
    name: "A ledger of what is missing",
    status: "works",
    what: "Every system call, information class, flag or DLL function a program reached that gala does not implement yet is counted and listed at the end of the run. No gap stays hidden behind a crash elsewhere.",
    how: "Ranked by how often each was hit, the list is the work queue for the next program.",
    proof: ["ledger_test"],
  },
  {
    id: "crash",
    name: "Watchdogs and a crash record that survives reboots",
    status: "works",
    what: "A stuck CPU is caught by a watchdog, and a crash writes its message, backtrace and last events to the disk, where the next boot finds and prints them.",
    how: "An always-on flight recorder keeps each CPU's last 256 system calls and exits, at the cost of a few stores each.",
    proof: ["watchdog", "kernel_watchdog", "crash_record"],
  },
  {
    id: "lockdep",
    name: "Lock-order checking",
    status: "works",
    what: "Two locks taken in opposite orders on two paths are reported the first time the inversion is seen, before they ever deadlock.",
    how: "On in debug kernels, host tests and gala-um, so CI catches an inversion even when the timing never lines up.",
  },
];

// ---------------------------------------------------------------------------
// Planned

export type Planned = { name: string; what: string };

export const planned: Planned[] = [
  {
    name: "gala micro on a business card",
    what: "a card-sized board with a small colour screen that plays the demonstration by itself when plugged into a phone or a charger, and Mines at the press of a button, to hand out at events",
  },
  {
    name: "Microsoft Edge and WebView2",
    what: "after Chromium, the stock Edge, and the WebView2 runtime that the new Outlook and many other apps embed",
  },
  {
    name: "A remote desktop",
    what: "the Windows App on macOS, iOS and Android (mstsc on Windows and FreeRDP connect already), resizable desktops, the clipboard, RemoteApp, sound and drives",
  },
  {
    name: "A relay for remote sessions",
    what: "remote sessions from a browser on networks that accept no incoming connections (carrier-grade NAT, routers that map no ports), through a TURN relay; and UPnP for the routers that map ports only that way",
  },
  {
    name: "Docker and Podman",
    what: "Podman, Docker and Kubernetes in a Linux distribution on gala, used from Windows through Docker's own CLI and Podman for Windows, with no virtual machine",
  },
  {
    name: "x64 Windows programs on ARM64",
    what: "x64 code translated to ARM64 on the fly, then 32-bit x86 the same way",
  },
  {
    name: "Android applications",
    what: "binder, the Android runtime and software graphics, x86_64 images first",
  },
  {
    name: "An AI-enabled start menu",
    what: "every system action described once, so AI clients can use it as a tool and the start menu can take requests in plain language",
  },
  {
    name: "Sound and USB",
    what: "winmm's waveOut and DirectSound over WASAPI; USB sticks as disks (USB keyboards, mice and network adapters already work, behind hubs too, and can be plugged in and unplugged; a stick is read and written for the hardware report)",
  },
  {
    name: "Beside Windows",
    what: "a tool on Windows shrinks its C: drive, the installer puts gala in the space freed, and the boot menu offers both systems",
  },
  {
    name: "Real laptops",
    what: "disk, USB, network and power drivers, so a laptop runs gala and takes every update by itself",
  },
  {
    name: "Virtual machines",
    what: "QEMU running inside gala, then gala as the hypervisor behind Linux's /dev/kvm and the Windows Hypervisor Platform",
  },
];

// ---------------------------------------------------------------------------
// Tooling

export type Tool = { cmd: string; what: string };
export type ToolGroup = { title: string; intro: string; tools: Tool[] };

export const toolGroups: ToolGroup[] = [
  {
    title: "Build and run",
    intro:
      "One driver, cargo xtask, builds the whole system and boots it in a pinned QEMU.",
    tools: [
      {
        cmd: "cargo xtask build",
        what: "the kernel, the DLLs, the test programs and a bootable ISO",
      },
      { cmd: "cargo xtask run", what: "boot it in QEMU with the serial log in the terminal" },
      {
        cmd: "cargo xtask iso --file app.exe run=app.exe",
        what: "an image that runs your own program; write it to a USB stick to boot a PC",
      },
      {
        cmd: "cargo xtask serve nginx 8080",
        what: "keep a server scenario running and open it in your browser, or ssh in",
      },
      { cmd: "cargo xtask qemu", what: "build the pinned QEMU once" },
    ],
  },
  {
    title: "Test",
    intro:
      "Every feature starts as a test program whose expected output is real Windows'. A scenario boots gala, runs it and checks the output.",
    tools: [
      {
        cmd: "cargo xtask test",
        what: "the whole suite: unit tests, gala-um, record and replay, then every boot scenario",
      },
      { cmd: "cargo xtask boot-test sqlite", what: "only the scenarios whose name matches" },
      {
        cmd: "cargo xtask um-test",
        what: "the Windows and Linux test programs in gala-um, in seconds rather than minutes",
      },
      {
        cmd: "cargo xtask report / compare",
        what: "every test program on gala, checked against the same run on Windows 11",
      },
      {
        cmd: "cargo xtask lx-expect",
        what: "the Linux test programs against transcripts from real Linux",
      },
    ],
  },
  {
    title: "Find out why",
    intro:
      "A failure has to explain itself. Every run ends with a ledger of missing functions, and a failed run leaves its log, a triage summary and the state behind.",
    tools: [
      { cmd: "cargo xtask triage <log>", what: "the summary of a failed run: where it stopped and why" },
      { cmd: "cargo xtask symbolize <log>", what: "kernel backtraces resolved to functions" },
      {
        cmd: "cargo xtask screenshot",
        what: "PNGs of the screen at chosen moments of a run",
      },
      {
        cmd: "cargo xtask events / profile / perfetto",
        what: "the JSON event stream, the sampling profiler, and a timeline for ui.perfetto.dev",
      },
      { cmd: "cargo xtask otel", what: "the same events as OpenTelemetry" },
      {
        cmd: "cargo xtask disk-files <image>",
        what: "the files a run wrote to C:, read with the kernel's own code",
      },
    ],
  },
  {
    title: "Shake out the rare bugs",
    intro:
      "Races and lost wake-ups are hunted on purpose rather than waited for.",
    tools: [
      {
        cmd: "cargo xtask fault-test",
        what: "programs run while allocations and network sends fail on purpose",
      },
      {
        cmd: "cargo xtask sim-test --seed S",
        what: "deterministic simulation: a race found once is replayed from its seed",
      },
      { cmd: "cargo xtask replay-test", what: "record a run's inputs and play them back" },
      { cmd: "cargo xtask alloc-audit", what: "finds allocations that could panic in the kernel's machine code" },
      { cmd: "cargo xtask bench", what: "micro-benchmarks, compared with Windows operation by operation" },
    ],
  },
  {
    title: "Long runs",
    intro:
      "Some failures come half an hour into a run, as with the Office install. Work on them starts from a saved machine instead of a fresh boot.",
    tools: [
      {
        cmd: "boot-test … --snapshot-at <line>",
        what: "save the whole machine when a log line appears",
      },
      { cmd: "boot-test --from-snapshot <name>", what: "resume it, as often as you like" },
      {
        cmd: "--hot-swap-unsafe",
        what: "patch changed DLLs or kernel functions into the resumed machine. Never counted as a pass",
      },
    ],
  },
];

export type InsideTool = { name: string; what: string };

/** Programs that come with gala and run on it. */
export const insideTools: InsideTool[] = [
  {
    name: "gala",
    what: "the system's command line: start, list, snap and close windows, set the wallpaper, list and end processes. It reaches everything the desktop does.",
  },
  {
    name: "gala install",
    what: "installs software from winget's manifests with the vendor's own installer (zip, NSIS, Inno Setup), and upgrades and uninstalls it.",
  },
  {
    name: "taskmgr.exe, explorer.exe",
    what: "the task manager and the file explorer, for Windows and Linux alike.",
  },
  {
    name: "cmd.exe, conhost.exe, wsl.exe",
    what: "the command prompt, the console host behind every console window and SSH session, and the door into the Linux distributions.",
  },
];

/** Tools that live beside the code rather than in xtask. */
export const repoTools: InsideTool[] = [
  {
    name: "gala-um",
    what: "the NT layer and the Linux personality built as an ordinary Linux process. Windows test programs and Linux ones that do not fork run in milliseconds, under gdb, perf and sanitizers, with no virtual machine, or through the x86-64 interpreter.",
  },
  {
    name: "Git hooks",
    what: "cargo xtask lint before every commit, and CI's Clippy checks before every push, so a problem is caught before it reaches anyone else.",
  },
  {
    name: "tools/",
    what: "Python helpers: the import survey (what a program needs that gala lacks), the Office survey, the Linux roots built from Ubuntu's packages.",
  },
  {
    name: "run-all.ps1",
    what: "runs every test program on a real Windows 11 machine and writes the report that cargo xtask compare reads.",
  },
  {
    name: "Docker image",
    what: "the whole suite in a container, for machines that are not Linux.",
  },
  {
    name: "CI",
    what: "every pull request boots every scenario in QEMU and runs the test programs on a Windows runner.",
  },
];

// ---------------------------------------------------------------------------
// Principles

export type Decision = { title: string; body: string };

export const decisions: Decision[] = [
  {
    title: "Clean room, without exceptions",
    body: "Nothing comes from disassembly, decompiled code or leaked source. The sources are public documentation, the Windows Internals books, mingw-w64's headers, Wine and ReactOS, and how real Windows behaves when tested from the outside.",
  },
  {
    title: "Compatible at the ABI and nowhere else",
    body: "Programs see Windows. Under that boundary, memory, scheduling, I/O and drivers are gala's own, so they can be redesigned and tuned.",
  },
  {
    title: "Tests first, against real Windows",
    body: "A piece of work starts as a Windows program whose expected output is Windows 11's. It is seen failing on gala first, and the implementation follows.",
  },
  {
    title: "The kernel survives running out of memory",
    body: "Every allocation in the kernel can fail. The APIs that would panic instead are banned by lint.",
  },
  {
    title: "unsafe confined to a short list",
    body: "Only the architecture layer, boot, the heap and the context switch may use unsafe Rust, and every block states why it is sound.",
  },
  {
    title: "Live update designed in",
    body: "State held as versioned data, system calls that can restart, drivers that survive a reset, one clock. These keep a future update without a reboot possible.",
  },
  {
    title: "A failure explains itself",
    body: "Every change ships with the logs, events and saved state that would explain its own failure.",
  },
  {
    title: "Root causes, not wider timeouts",
    body: "A failure is fixed where it arises. A stopgap is named as one, tracked and replaced.",
  },
];

// ---------------------------------------------------------------------------
// Screenshots

export type Shot = { src: string; title: string; caption: string };

export const shots: Shot[] = [
  {
    src: "/shots/start-menu.webp",
    title: "The start menu",
    caption: "Pinned apps install on first click; Linux distributions sit beside them.",
  },
  {
    src: "/shots/gimp.webp",
    title: "GIMP",
    caption: "A Linux program, through gala's Wayland server, in a desktop window.",
  },
  {
    src: "/shots/inkscape.webp",
    title: "Inkscape",
    caption: "Ubuntu's Inkscape, drawing an SVG on its canvas.",
  },
  {
    src: "/shots/taskmgr-processes.webp",
    title: "Task manager",
    caption: "Windows apps, background processes and a Linux distribution's processes in one list.",
  },
  {
    src: "/shots/taskmgr-performance.webp",
    title: "Performance",
    caption: "Both processors, memory, disk and network.",
  },
  {
    src: "/shots/explorer.webp",
    title: "File explorer",
    caption: "Browsing a Linux distribution, with the file's Linux permissions.",
  },
  {
    src: "/shots/xterm.webp",
    title: "Xwayland",
    caption: "An X11 xterm, with gala as its window manager.",
  },
  {
    src: "/shots/boot.webp",
    title: "Booting",
    caption: "قلعة: gala's boot screen.",
  },
];

// ---------------------------------------------------------------------------
// gala micro (`micro/`, ROADMAP MI). The pictures are the monitor's, as the
// emulator of the chip decodes them (`cargo xtask micro-demo`); the figures
// are of the same run, not a real board's yet, which `limits` says.

export const micro: {
  title: string;
  intro: string;
  shots: Shot[];
  points: { title: string; body: string }[];
  needs: string[];
  limits: string[];
} = {
  title: "gala micro: a computer on a $7 chip",
  intro:
    "The Raspberry Pi Pico 2 W is a microcontroller board of about $7, with 520 KB of RAM and 4 MB of flash. gala micro runs unmodified Windows and Linux programs on it, one at a time: an editor of each, and a Windows game with its window and menus. It runs on a real board and in an emulator of the chip; the times on this page are the emulator's.",
  shots: [
    {
      src: "/shots/micro-edit.webp",
      title: "Microsoft Edit",
      caption: "Microsoft's own edit.exe for 64-bit Windows, unmodified, here with 132 KB of RAM in use.",
    },
    {
      src: "/shots/micro-vi.webp",
      title: "vi",
      caption: "BusyBox's vi for 64-bit Linux, on the file Edit just saved, here with 40 KB of RAM in use.",
    },
    {
      src: "/shots/micro-mines.webp",
      title: "Mines",
      caption: "The Windows build of Simon Tatham's Mines, unmodified, with 188 KB of RAM in use, its picture included.",
    },
  ],
  points: [
    {
      title: "PC programs on an Arm chip",
      body: "The chip cannot run a PC's code, so gala micro translates it to the chip's own as it runs, into RAM no program is using, and answers the system calls of both Windows and Linux.",
    },
    {
      title: "Programs stay in flash",
      body: "A program's pages are read where they lie in flash. Only a page the program writes to takes RAM, 4 KB at a time.",
    },
    {
      title: "The free RAM is always on screen",
      body: "The last row of the screen shows how much of the 520 KB is free and what the program uses, as it runs. With a monitor and a keyboard, programs can have 416 KB.",
    },
    {
      title: "No frame buffer",
      body: "A picture of 640 by 480 pixels in 16 colours takes 150 KB. gala micro keeps only the parts that are not a plain colour or a letter, and puts each line together while the monitor shows it. Mines' whole picture takes 24 KB.",
    },
  ],
  needs: [
    "A Raspberry Pi Pico 2 W, powered over USB.",
    "For a monitor, a DVI adapter (such as Adafruit's DVI Sock for the Pico), soldered on, and an HDMI cable.",
    "A Bluetooth Low Energy keyboard with a US layout. Without one, a script types the demonstration.",
  ],
  limits: [
    "It runs on a real Pico 2 W, but the times here are still the emulator's.",
    "It runs one program at a time, with one window at most; there is no desktop.",
    "Edit takes about a tenth of a second to show what is typed, in the emulator.",
    "A move in Mines takes up to a third of a second, in the emulator, and up to two seconds on its largest board.",
    "Mines takes 4 seconds to start, and 13 with its largest board, 30 by 16, in the emulator.",
    "The board has no mouse yet: a Bluetooth keyboard or the script plays.",
    "The keyboard has to be paired again after the power was off.",
    "There is no image to download yet.",
  ],
};

/** Where it stands. `page`: gala micro's page is part of this site. */
export function microSteps(page: boolean): Step[] {
  return [
    { label: "Windows and Linux programs", status: "works", detail: "in an emulator of the chip" },
    { label: "Programs with windows", status: "works", detail: "one window, always maximized, with a title bar, menus and dialogs: Mines, in the emulator" },
    { label: "A monitor", status: "works", detail: "80 by 25 characters over HDMI, in the emulator" },
    { label: "A Bluetooth keyboard", status: "works", detail: "pairs and types into Edit and vi, in the emulator" },
    { label: "A real Pico 2 W", status: "works", detail: "its times not measured yet" },
    {
      label: "In your browser",
      status: page ? "works" : "planned",
      detail: "the same demonstration, typed by you",
    },
  ];
}

/** gala micro's page (/micro/, Micro.tsx and micro.ts). */
export const microPage = {
  title: "gala micro in your browser",
  /** The home page's link to it. */
  link: "Try gala micro",
  teaser: "The kernel for the $7 chip, in a browser tab: type into Microsoft Edit and play Mines in the RAM the chip has.",
  lede: "This is gala micro itself, the kernel that runs unmodified Windows and Linux programs on a Raspberry Pi Pico 2 W, compiled for the browser.",
  /** Two texts where a mouse and keys do it, and where fingers do. */
  takeOver: {
    mouse: "A demonstration runs by itself until you press a key in it or click it.",
    touch: "A demonstration runs by itself until you tap it or type into it.",
  },
  start: "Start gala micro",
  download: "Downloads {size} when you start it.",
  screen: "gala micro's screen",
  /** For who does not see the screen; `keys` is on it, too. */
  screenText: "What the screen shows",
  keysHelp: {
    mouse: "Click the screen to type into it. Tab goes to the program; Shift+Esc leaves the screen.",
    touch: "Tap the screen to click in it, and hold for a right click. Shift, Ctrl and Alt hold for the next key; press twice to lock them.",
  },
  choose: "Programs",
  demonstration: "Demonstration",
  restart: "Restart",
  keyboard: "On-screen keyboard",
  showKeys: "Show the on-screen keyboard",
  hideKeys: "Hide the on-screen keyboard",
  fullScreen: "Full screen",
  leaveFull: "Leave full screen",
  /** The keys of it that have no letter, for who does not see them. */
  keys: {
    Escape: "Escape",
    Tab: "Tab",
    Shift: "Shift",
    Control: "Control",
    Alt: "Alt",
    Enter: "Enter",
    Backspace: "Backspace",
    Insert: "Insert",
    Delete: "Delete",
    Home: "Home",
    End: "End",
    PageUp: "Page up",
    PageDown: "Page down",
    ArrowLeft: "Left arrow",
    ArrowRight: "Right arrow",
    ArrowUp: "Up arrow",
    ArrowDown: "Down arrow",
    " ": "Space",
    "to-letters": "Letters",
    "to-numbers": "Numbers and symbols",
    "to-functions": "Function keys",
    /** Shift, Ctrl or Alt, pressed twice. */
    locked: "locked",
  },
  showLog: "Show the kernel's log",
  hideLog: "Hide the kernel's log",
  copyLog: "Copy the log",
  copied: "Copied",
  home: "What is gala?",
  aboutTitle: "The same code as on the chip",
  about: [
    "The kernel, the terminal, the windows and the drawing of the picture are the code that the board's image has. Only what touches the hardware is the browser's: the clock, the keyboard, the mouse and the monitor.",
    "Programs get the same 104 pages of RAM as on the board, 416 KB, so the last row of the screen is true for the chip as well.",
    "The speed is not the chip's. Here your device interprets the programs' x64 code, and most devices are faster. The board translates it to its own code, and takes about a tenth of a second to show a key in Edit and up to half a second for a move in Mines, in the emulator of the chip.",
    "Nothing you type leaves your browser. The files live in the tab's memory, and are gone when you restart or close it.",
  ],
  howTitle: "How to use it",
  how: {
    mouse: [
      "In Edit, Ctrl+S saves, Ctrl+Q ends it, and Alt+F or the mouse opens the menus. Where the browser keeps a key for itself (Ctrl+W, Ctrl+N), use the menus.",
      "In Mines, click a square to open it and right-click it to put a flag. The arrow keys, Enter and Space do the same.",
    ],
    touch: [
      "In Edit, tap where you want to type, or a menu: File has Save and Exit.",
      "In Mines, tap a square to open it and hold it to put a flag.",
    ],
  },
  fullHow: "It starts full screen where the browser allows it, and fills the window elsewhere. The button under the programs leaves it.",
  viHow: "In vi, press i to type, Esc when done, and :wq and Enter to save and end it.",
  licencesTitle: "What it runs, and the licences",
  licences: {
    edit: "Microsoft Edit 2.1.0, Microsoft's own file, unmodified",
    mines: "Mines, from Simon Tatham's Portable Puzzle Collection, unmodified",
    spleen: "The Spleen font",
    gala: "gala micro",
    busybox: "vi is BusyBox 1.36.1",
    musl: "The musl C library, linked into BusyBox",
  },
  licence: "licence",
  source: "source code",
  notAffiliated: "gala is not affiliated with Microsoft.",
  messages: {
    downloading: "Downloading: {got} of {total}",
    starting: "Starting…",
    running: "{program} is running.",
    ended: "The program has ended. Choose another one, or the demonstration.",
    died: "gala micro stopped: {why} Press Restart to start it again; the log says more.",
    failed: "gala micro could not start: {why}",
  },
};

/** The source of the BusyBox that the page runs. */
export const busyboxSource = "https://github.com/bjorn-ali-goransson/gala-os/tree/busybox-source";

// ---------------------------------------------------------------------------
// Downloads (WORKFLOW "Downloadable images"): every image is the update
// feed's latest release (.github/workflows/release.yml), aarch64's from
// that release's aarch64 tree. Each file has `.sha256` and `.commit`
// beside it.

export const imagesUrl = "https://updates.gala-os.com/images/latest";

export type Image = {
  arch: string;
  file: string;
  size: string;
  what: string;
  /** The command that boots it, checked against the published image. */
  qemu: string;
  /** What the command needs besides QEMU. */
  needs: string;
};

export const images: Image[] = [
  {
    arch: "x86_64",
    file: "gala-x86_64.iso",
    size: "about 90 MB",
    what: "For PCs and x86_64 virtual machines. A hybrid image: it boots by BIOS or UEFI, from a CD drive or written to a USB stick.",
    qemu:
      "qemu-system-x86_64 -cpu max -m 1G -smp 2 -serial stdio \\\n" +
      "  -cdrom gala-x86_64.iso",
    needs: "QEMU (the qemu-system-x86 package, or qemu from Homebrew).",
  },
  {
    arch: "aarch64",
    file: "gala-aarch64.iso",
    size: "about 50 MB",
    what: "For QEMU's virt machine on ARM64, booted by UEFI. Real ARM64 hardware is not supported yet.",
    qemu:
      "qemu-system-aarch64 -machine virt,gic-version=3 -cpu max -m 1G -smp 2 -serial stdio \\\n" +
      "  -bios QEMU_EFI.fd \\\n" +
      "  -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-mouse-pci \\\n" +
      "  -device virtio-scsi-pci -device scsi-cd,drive=cd \\\n" +
      "  -drive if=none,id=cd,media=cdrom,file=gala-aarch64.iso",
    needs:
      "QEMU and its ARM64 UEFI firmware: QEMU_EFI.fd from the qemu-efi-aarch64 package (in /usr/share/qemu-efi-aarch64/), or edk2-aarch64-code.fd, which comes with QEMU (Homebrew: $(brew --prefix)/share/qemu/).",
  },
];

/**
 * The hardware report image (README "First boot on hardware"; xtask
 * `iso --report`, REPORT_CMDLINE): made by release.yml from the same
 * release as gala-x86_64.iso and published beside it, with its own
 * `.sha256` and `.commit`. Not one of `images`: it is for a USB stick
 * only, and what to do with it is `report` (the USB section).
 */
export const reportImage = {
  file: "gala-report.iso",
  size: "about 130 MB",
  title: "Hardware report",
  what: "For a PC gala has not run on yet. Written to a USB stick and booted, it is the x86_64 image that also writes a text file about the machine onto that same stick, and nothing else: not to the PC's own disks, not to any other stick.",
  label: "How to use it",
};

/** Using the hardware report image (the USB section's last part; kernel
 * hwreport, README "First boot on hardware"). */
/** Where a hardware report is sent: a new issue on gala's repository with
 * the hardware report form (.github/ISSUE_TEMPLATE/hardware-report.yml). */
export const reportIssueUrl =
  "https://github.com/bjorn-ali-goransson/gala-os/issues/new?template=hardware-report.yml";

export const report: { title: string; intro: string; steps: UsbStep[]; holds: string } = {
  title: "Tell us how your PC did",
  intro:
    "gala has not yet been tried on physical PCs, and a report from yours is the most useful thing you can give it. The hardware report image boots like the one above and writes what gala found on the machine into a text file on the stick it booted from, so you can read it on another computer and send it.",
  steps: [
    {
      title: "Write it to a USB stick",
      body: "Download gala-report.iso and write it to a stick of 256 MB or more as above: it erases the stick. Put the stick in a USB port of the PC itself if you can; a blue USB 3 port is fine. gala drives hubs too, but so far only in virtual machines.",
    },
    {
      title: "Start the PC from it",
      body: "With Secure Boot off, start the PC from the stick, by UEFI or by the legacy BIOS mode. The screen shows gala's log. When it says that the report is on the USB stick, the file is written (that can take a minute), and gala's desktop follows 20 seconds later. The file is written again every 30 seconds while the log grows, so you can turn the PC off at any time. If the boot stops before that line, wait a minute anyway: what was gathered so far is on the stick. If the screen says the report could not be written, take a photo of the screen instead.",
    },
    {
      title: "Read the report",
      body: "On another computer, open the stick's drive named GALA REPORT and its GALA-REPORT folder: report-1.txt is the first boot's, report-2.txt the next one's, and so on. Windows may also show the stick's other partitions, which hold the image, and offer to format them: choose Cancel.",
    },
    {
      title: "Send it",
      body: "Please send the report file, also when gala did not start at all: a report of what went wrong on a real machine is what gets it fixed. The button below opens a hardware report on gala's GitHub page, where you name the PC, say what you saw and attach the file. It is plain text, so you can read all of it before you send it.",
    },
  ],
  holds:
    "What the file holds: the processor, the firmware and the PC's maker, model and BIOS version, the memory, the ACPI tables, every PCI device with the driver gala has for it (or none), the USB devices, the disks, the screen, the keyboard and mouse, and gala's log of the boot. Serial numbers and network (MAC) addresses are left out.",
};

/** What a downloaded image does when it boots (xtask DEMO_CMDLINE*). */
export const imageDemo =
  "Each image is a developer build of main's latest commit that passed every test: both are the update feed's latest release, made anew with each release. It boots the kernel, assembles C:, and runs a few demonstration programs: a minimal Windows program on both machines, and on x86_64 also a Go program and one that starts a thousand goroutines across both processors. Their output and the kernel's log go to the serial console, which the command's serial option shows in your terminal: expect lines such as “Hello from user mode!” and “gala: boot ok”. Then QEMU's window shows gala's desktop: the taskbar, the clock, and the start menu, which the Windows key or a click on the start button opens. Close QEMU's window, or press Ctrl+C in the terminal, to stop it.";

// ---------------------------------------------------------------------------
// gala in the browser (ROADMAP WA; docs/GALA_WEB.md "The published page"):
// the page at /try/ and its link from the home page. The files it runs
// (the module, the programs, the loader) are not in web/: the build takes
// the page bundle the system's pipeline published (WORKFLOW "The
// website").

export const browser = {
  title: "gala in your browser",
  /** The home page's link to it. */
  link: "Run it in your browser",
  teaser:
    "The real kernel, compiled to WebAssembly, in a browser tab: its desktop on a canvas and real Windows programs on its start menu. Nothing to install.",
  lede: "This is the gala kernel itself, compiled to WebAssembly and running in this tab: the same NT layer, window manager and desktop that boot on a PC, drawn on a canvas. The programs on its start menu are real 64-bit Windows programs, their x86-64 code interpreted one instruction at a time and, where it runs often, translated to WebAssembly.",
  speed: "The kernel and the desktop run as WebAssembly, close to native speed. A Windows program's x86-64 code is translated to WebAssembly as it runs: the Command Prompt's window is up about two seconds after its tile is clicked, File Explorer's about three.",
  what: [
    "The start menu opens with the Windows key (or the button below the screen) or a click on the start button.",
    "Command Prompt, the Hello window, Task Manager and File Explorer start from its tiles; Win+E opens File Explorer.",
    "The Command Prompt has BusyBox's commands (busybox-w32): ls, cat, grep, sed, vi, find, sh and the rest, typed by name, and pipelines such as echo hi | wc -c.",
    "A web server runs inside gala when you ask for it: the start menu's \"Web server (Nginx)\" tile downloads Nginx (about 7.7 MB more, checked against the page's list of files; its bar shows how far), installs and starts it, and \"Open gala's web server\" above the desktop then opens its page in a tab of your own browser.",
    "Everything runs in your browser: no server runs anything for the page, and gala's disk lives in the tab's memory, gone when you close it.",
  ],
  needs:
    "A current Chrome or Edge on a computer, with a few hundred megabytes of memory to spare. Firefox and Safari are not supported for now, and phones are not expected to manage.",
  isolation:
    "The kernel's threads share one memory, which browsers allow only on a page that is cross-origin isolated. The server has to ask for that with two headers, and GitHub Pages, which serves this site, cannot send them. So the page installs a small service worker that adds them to this page's own files, and reloads once. It covers this page only, nothing else on gala-os.com.",
  start: "Start gala",
  /** The page's link to the home page. */
  about: "What is gala?",
  /** The page's link to the notice of its licenses and BusyBox's source
   * (licenses.txt, published with the page bundle: `cargo xtask wasm-page`). */
  licenses: "Licenses and source code",
  winKey: "Windows key",
  showLog: "Show the kernel's log",
  hideLog: "Hide the kernel's log",
  dump: "State dump to the log",
  /** The link to what a server inside gala serves (the bridge). */
  serving: "Open gala's web server",
  /** A program's HTTP request the browser would not carry (try.ts). */
  net: {
    refused:
      "A program asked for {url}, but the browser gave this page no answer it may read: the server does not let other sites' pages read its answers (CORS), or there was no answer at all.",
    insecure:
      "A program asked for {url}, but a secure page may not make plain http requests; the program would need the https address.",
    proxy: "Send every request through a CORS proxy:",
    use: "Use",
    close: "Close",
    using: "Requests now go through {proxy}.",
  },
  /** What the page says while it works (try.ts). */
  messages: {
    isolating: "Installing the page's service worker, then reloading once…",
    downloading: "Downloading: {got} of {total}",
    booting: "Starting the kernel…",
    failed: "gala stopped: {why}",
    cannot: "This browser cannot run gala here:",
    noWorker:
      "it has no service workers on this page (a private window in Firefox turns them off, and so can a browser's settings), so the page cannot be made cross-origin isolated.",
    notIsolated:
      "the page was reloaded under its service worker but is still not cross-origin isolated, which this browser has not done for it.",
    missing: "it lacks {what}.",
  },
};

// ---------------------------------------------------------------------------
// The remote session page (/connect/, Connect.tsx and connect.ts): what a
// QR code from `gala remote allow` opens. Its words, in the page's
// language; the page's script fills the {placeholders}.
export const connect = {
  title: "A remote session to gala",
  description:
    "Help someone on their gala computer from this browser: its owner shows a QR code, you type the code it shows, and once they allow it and you log on you see and control their screen. The browser reaches gala directly; no server sees the session.",
  lede: "This page connects your browser straight to a gala computer whose owner offered a remote session. Nothing of the session passes through gala-os.com: the link's details stay in this browser (the part after # is never sent to any server), and the connection is encrypted end to end.",
  /** No link: how to get one. */
  noLink:
    "Open this page from the QR code or link that gala shows. On the gala computer, its owner runs gala remote allow in a console as an administrator.",
  needs: "A current Chrome, Edge, Firefox or Safari, on a computer or a phone.",
  about: "What is gala?",
  messages: {
    badLink: "This link is damaged ({why}). Scan the QR code again, or ask for a new link.",
    loading: "Loading…",
    connecting: "Connecting to gala at {address}…",
    noAnswer:
      "gala did not answer at {address}. The offer may have expired or been withdrawn (ask its owner for a new one), or a network between you blocks it.",
    wrongComputer:
      "The computer at {address} is not the one the link names: its certificate is another one. Ask the owner for a new link.",
    failed: "The connection failed: {why}",
    hello: "Connected to {name}. Its owner sees a six-digit code on gala's screen: ask them for it and type it here.",
    left: "{left} attempts left.",
    wrong: "That is not the code gala shows. {left} attempts left.",
    checking: "Checking the code…",
    paired: "The code is right. Waiting for the owner to let you in on gala's screen…",
    approved: "The owner let you in. Log on with an account of {name}; you will see and control the owner's screen:",
    denied: "gala ended the session: {why}.",
    loggingOn: "Logging on…",
    ended: "The session ended: {why}",
    closed: "The session ended.",
  },
  code: "Code",
  join: "Connect",
  user: "User name",
  password: "Password",
  logOn: "Log on",
  disconnect: "Disconnect",
  /** The reasons gala gives (remote_link::pair::Denied). */
  denied: {
    owner: "the owner did not allow the session",
    attempts: "too many wrong codes",
    timedOut: "nobody answered in time",
    withdrawn: "the owner withdrew the offer",
  },
};

// ---------------------------------------------------------------------------
// Booting a PC from a USB stick (README "Booting a PC from a USB stick").
// The image boots as a USB stick under BIOS and UEFI in QEMU (a raw disk
// under SeaBIOS and OVMF, and a USB mass-storage device behind xHCI); no
// physical PC is in the tests yet, which `limits` says.

export type UsbWay = {
  /** The system the stick is written from. */
  name: string;
  how: string;
  /** Commands, in order; `<device>` stands for the stick. */
  cmds?: string[];
};

export type UsbStep = { title: string; body: string; ways?: UsbWay[] };

export const usb: {
  intro: string;
  needs: string[];
  steps: UsbStep[];
  limits: string[];
} = {
  intro:
    "The x86_64 image boots a PC directly, by BIOS or UEFI. Written to a USB stick, it runs entirely from memory and leaves the computer's own disks as they were, unless you install gala onto one from its start menu.",
  needs: [
    "A USB stick of 1 GB or more whose contents you can lose: writing the image erases it.",
    "A 64-bit Intel or AMD PC with 256 MB of memory or more (Intel from 2012 or AMD from 2015 onwards, for its random-number instruction). From the stick the whole image is loaded into memory; installed on a disk, gala reads its files from there as they are used, and its desktop and programs run in 160 MB.",
    "gala-x86_64.iso from the download above, its SHA-256 checked.",
  ],
  steps: [
    {
      title: "Write the image to the stick",
      body: "The image is written byte for byte to the whole stick, not copied onto it as a file. Check the stick's name twice: the wrong one erases another disk.",
      ways: [
        {
          name: "Windows",
          how: "With Rufus: choose the stick under Device, choose the image with SELECT, then START. When Rufus asks how to write it, choose DD Image mode. balenaEtcher works too: Flash from file, Select target, Flash.",
        },
        {
          name: "macOS",
          how: "Find the stick in the list (say /dev/disk4), unmount it, write the image to its raw device (rdisk), then eject it. Or use balenaEtcher.",
          cmds: [
            "diskutil list",
            "diskutil unmountDisk /dev/disk4",
            "sudo dd if=gala-x86_64.iso of=/dev/rdisk4 bs=4m",
            "diskutil eject /dev/disk4",
          ],
        },
        {
          name: "Linux",
          how: "Find the stick in the list (say /dev/sdb: the whole device, not a partition such as /dev/sdb1), then write the image to it.",
          cmds: [
            "lsblk",
            "sudo dd if=gala-x86_64.iso of=/dev/sdb bs=4M conv=fsync status=progress",
          ],
        },
      ],
    },
    {
      title: "Turn Secure Boot off",
      body: "On a UEFI PC, open the firmware's settings (a key at power-on, often F2, Del or F10), find Secure Boot under Security or Boot and disable it: the bootloader on the image is not signed yet. If Windows on that PC uses BitLocker, have its recovery key at hand, as changing Secure Boot can make Windows ask for it. Turn Secure Boot back on when you are done.",
    },
    {
      title: "Start the PC from the stick",
      body: "Plug the stick in, power the PC on and press its boot menu key (often F12, F11, F10, F9 or Esc), then choose the USB stick; where it is listed twice, the UEFI entry. On an Intel Mac, hold the Option key at power-on. Macs with Apple silicon cannot start it.",
    },
    {
      title: "What you will see",
      body: "gala's boot screen, then its log scrolling as it starts, and then its desktop with the taskbar and the start menu. To leave, press the power button: gala shuts down, as Windows does (if the PC stays on, hold the button until it turns off). Then take the stick out: the PC starts its usual system.",
    },
  ],
  limits: [
    "It is tested in virtual machines, booted from a USB stick under BIOS and UEFI, but not yet on physical PCs: expect some not to start it. The hardware report image below writes what gala found on yours to the stick.",
    "The keyboard and mouse work as PS/2 devices, or as USB ones, plugged in before gala starts or while it runs, on the PC's own ports or behind USB hubs (gala's own USB driver reads them, tested in virtual machines).",
    "The network is a USB Ethernet adapter of the standard CDC-ECM or NCM kind, its address asked for by DHCP: tested in virtual machines, not yet on a physical PC. A PC's built-in network card, its Wi-Fi card and its sound chip have no driver yet: Wi-Fi and sound are built and tested in virtual machines only. USB serial adapters (CDC-ACM and FTDI) and USB touch screens are driven, also tested in virtual machines only.",
    "Its start menu's “Install gala” (through UAC) puts gala onto a whole disk, erasing it, and on a UEFI or BIOS PC that disk then starts gala by itself. This is tested in virtual machines only: gala's NVMe and AHCI drivers, one of which a PC's disk needs, have not yet run on a physical one. gala drives every disk it finds (each NVMe namespace and each AHCI port, completions by interrupt, several requests at once), and does not install beside another system yet.",
  ],
};
