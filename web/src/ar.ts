// The Arabic page's texts, keyed by the English text they translate
// (i18n.tsx). A change to an English text in content.ts, App.tsx,
// Diagrams.tsx or head.ts needs its entry here changed with it: the
// build fails naming each English text that has no Arabic. So does a
// new or retitled row in docs/ROADMAP.md's status tables, whose titles
// the roadmap section shows (roadmap.ts; WORKFLOW "The website"). Names of
// programs, APIs and code stay in Latin script, inside the Arabic.
export const ar: Record<string, string> = {
  "gala — a Rust kernel that runs Windows programs":
    "gala — نواة بلغة Rust تشغّل برامج Windows",
  "gala is a from-scratch x86_64 operating system kernel in Rust that runs unmodified Windows programs on its own clean-room system DLLs, with a Linux personality on the same core.":
    "gala نواة نظام تشغيل x86_64 مكتوبة من الصفر بلغة Rust، تشغّل برامج Windows دون تعديل على مكتبات DLL للنظام مكتوبة من الصفر بأسلوب الغرفة النظيفة، مع شخصية Linux على النواة نفسها.",
  "A from-scratch x86_64 kernel in Rust. Unmodified Windows programs, clean-room system DLLs, a Linux personality on the same core.":
    "نواة x86_64 مكتوبة من الصفر بلغة Rust. برامج Windows دون تعديل، ومكتبات DLL للنظام بأسلوب الغرفة النظيفة، وشخصية Linux على النواة نفسها.",
  "gala's desktop with the start menu open: pinned Windows apps, and Ubuntu under Linux distributions.":
    "سطح مكتب gala وقائمة ابدأ مفتوحة: تطبيقات Windows مثبّتة، وUbuntu ضمن توزيعات Linux.",
  "Skip to content":
    "انتقل إلى المحتوى",
  "Sections":
    "الأقسام",
  "How it works":
    "كيف يعمل",
  "Beyond a reboot":
    "ما بعد إعادة التشغيل",
  "Components":
    "المكوّنات",
  "In progress":
    "قيد العمل",
  "What runs":
    "ما الذي يعمل",
  "Tooling":
    "الأدوات",
  "Try it":
    "جرّبه",
  "From a USB stick":
    "من ذاكرة USB",
  "A from-scratch operating system in Rust":
    "نظام تشغيل مكتوب من الصفر بلغة Rust",
  "Runs Windows programs. Owes Windows nothing underneath.":
    "يشغّل برامج Windows، ولا يدين لـ Windows بشيء في أعماقه.",
  "What runs on it":
    "ما الذي يعمل عليه",
  "Download":
    "التنزيل",
  "Boot it from USB":
    "أقلِعه من ذاكرة USB",
  "gala's desktop with the start menu open: pinned apps, and Ubuntu under Linux distributions.":
    "سطح مكتب gala وقائمة ابدأ مفتوحة: تطبيقات مثبّتة، وUbuntu ضمن توزيعات Linux.",
  "An operating system is built in layers. A program asks the layer below for what it needs, and the request travels down until something can do the work. gala's trick is at one particular layer: the system call boundary.":
    "يُبنى نظام التشغيل على طبقات. يطلب البرنامج ما يحتاجه من الطبقة التي تحته، وينتقل الطلب نزولًا حتى يصل إلى ما يستطيع تنفيذه. وسرّ gala يكمن في طبقة بعينها: حدّ استدعاءات النظام.",
  "Why the system call boundary?":
    "لماذا حدّ استدعاءات النظام؟",
  "Why not copy Windows' internals?":
    "لماذا لا تُنسخ البنية الداخلية لـ Windows؟",
  "Because they aren't needed and aren't ours to copy. Below the boundary, gala's memory manager, scheduler, file system and drivers are its own design. That leaves them free to change, for example to be replaced while programs are still running.":
    "لأنها غير ضرورية، وليس لنا أن ننسخها. تحت هذا الحدّ، مدير الذاكرة والمُجدول ونظام الملفات والمُشغّلات في gala كلها من تصميمها الخاص، فتبقى حرّة في التغيّر، كأن تُستبدل مثلًا بينما البرامج لا تزال تعمل.",
  "Where does Linux fit?":
    "أين يقع Linux من ذلك؟",
  "A personality is a translation layer from one system's calls to the core. gala has two. Linux programs bring their own libraries (glibc, GTK) and make Linux system calls, and the Linux layer answers them with the same core the Windows layer uses.":
    "الشخصية طبقة ترجمة من استدعاءات نظام ما إلى النواة. لدى gala شخصيتان. تجلب برامج Linux مكتباتها الخاصة (glibc وGTK) وتُجري استدعاءات نظام Linux، فتجيب عنها طبقة Linux بالنواة نفسها التي تستخدمها طبقة Windows.",
  "One system call, step by step":
    "استدعاء نظام واحد، خطوة بخطوة",
  "What happens when a program reads a file:":
    "ما يحدث حين يقرأ برنامج ملفًا:",
  "The path of a ReadFile call through gala":
    "مسار استدعاء ReadFile عبر gala",
  "ReadFile":
    "ReadFile",
  "the program calls kernel32.dll":
    "يستدعي البرنامج kernel32.dll",
  "NtReadFile":
    "NtReadFile",
  "kernel32 calls into ntdll.dll":
    "تستدعي kernel32 مكتبة ntdll.dll",
  "syscall":
    "syscall",
  "ntdll puts the call's number in a register and enters the kernel":
    "تضع ntdll رقم الاستدعاء في سجلّ المعالج وتدخل النواة",
  "Entry and dispatch":
    "الدخول والتوزيع",
  "registers saved; the number picks the service":
    "تُحفظ سجلّات المعالج، ويحدّد الرقم الخدمة المطلوبة",
  "Handle and access":
    "المقبض والصلاحيات",
  "the handle names a file object; the caller's token is checked":
    "يشير المقبض إلى كائن ملف، ويُتحقّق من رمز الوصول الخاص بالمستدعي",
  "File system":
    "نظام الملفات",
  "the data comes from C:, through the disk driver if needed":
    "تأتي البيانات من C:، عبر مُشغّل القرص عند الحاجة",
  "Back":
    "العودة",
  "a status code returns and the program carries on":
    "يُعاد رمز الحالة ويتابع البرنامج عمله",
  "Every system call also feeds gala's own diagnostics. A function that gala lacks is listed in a ledger at the end of the run, so no gap stays hidden.":
    "كل استدعاء نظام يغذّي أيضًا أدوات التشخيص في gala. وأي دالة تفتقدها gala تُدرج في سجلّ حصر عند نهاية التشغيل، فلا تبقى أي ثغرة خفية.",
  "From power-on to the first program":
    "من التشغيل إلى أول برنامج",
  "The boot sequence":
    "تسلسل الإقلاع",
  "Firmware":
    "البرنامج الثابت",
  "UEFI or BIOS":
    "UEFI أو BIOS",
  "Limine":
    "Limine",
  "loads the kernel and its files":
    "يحمّل النواة وملفاتها",
  "Kernel start":
    "بدء النواة",
  "memory, clock, every CPU":
    "الذاكرة، والساعة، وكل المعالجات",
  "Drivers":
    "المُشغّلات",
  "disk, network, screen":
    "القرص، والشبكة، والشاشة",
  "C: assembled":
    "تجميع C:",
  "DLLs, registry, user profiles":
    "مكتبات DLL، والسجل، وملفات تعريف المستخدمين",
  "Programs":
    "البرامج",
  "services, then the desktop":
    "الخدمات، ثم سطح المكتب",
  "Two systems, one desktop":
    "نظامان، وسطح مكتب واحد",
  "Most systems lose everything that is running when the kernel changes or the machine stops. gala is built so that running state can outlive both: written down, carried over and started again.":
    "تفقد معظم الأنظمة كل ما يعمل حين تتغيّر النواة أو يتوقف الجهاز. أما gala فمبنيّة بحيث تتجاوز الحالة الجارية كليهما: تُدوَّن، وتُنقل، ثم تُستأنف.",
  "The running kernel hands the machine to a new kernel image, without the firmware or the bootloader, and the programs carry on: their memory stays where it is, threads blocked in waits and I/O are reissued, and open TCP and UDP connections survive.":
    "تسلّم النواة الجارية الجهاز إلى صورة نواة جديدة دون المرور بالبرنامج الثابت أو مُحمّل الإقلاع، وتتابع البرامج عملها: تبقى ذاكرتها في مكانها، وتُعاد إصدار عمليات الانتظار والإدخال/الإخراج للخيوط المحجوبة، وتبقى اتصالات TCP وUDP المفتوحة قائمة.",
  "Every thread is stopped at a quiescent point and the kernel's state is written as a versioned record. The new kernel can be a newer build with a different state format; what it cannot carry yet makes the handover refuse with the reason, never half-happen.":
    "يُوقَف كل خيط عند نقطة سكون، وتُكتب حالة النواة سجلًّا ذا إصدار. يمكن أن تكون النواة الجديدة بناءً أحدث بصيغة حالة مختلفة؛ وما لا تستطيع نقله بعد يجعل التسليم يُرفض مع ذكر السبب، ولا يحدث نصفه أبدًا.",
  "A running machine is saved when a chosen line appears in its log and resumed from there, as often as wanted. One snapshot can be resumed twice to try two fixes from the same state.":
    "يُحفظ الجهاز الجاري حين يظهر سطر مختار في سجل الأحداث، ويُستأنف من هناك كلما شئت. ويمكن استئناف اللقطة الواحدة مرتين لتجربة إصلاحين من الحالة نفسها.",
  "The Office install takes 28 minutes to reach the step that fails. Saved there, it resumes in 3 seconds and reaches the end 21 seconds later. A snapshot only resumes on the build it was taken with, and every difference is named.":
    "يستغرق تثبيت Office ‏28 دقيقة ليبلغ الخطوة التي يفشل فيها. وإذا حُفظ هناك، يُستأنف في 3 ثوانٍ ويبلغ النهاية بعد 21 ثانية. لا تُستأنف اللقطة إلا على البناء الذي أُخذت به، ويُسمّى كل اختلاف.",
  "A fix to a DLL or to the kernel is patched into a resumed snapshot, into every process that has it loaded, without starting over.":
    "يُرقَّع إصلاحُ مكتبة DLL أو النواة داخل لقطة مُستأنفة، في كل عملية حمّلتها، دون البدء من جديد.",
  "The old and new builds are compared function by function. Every program thread is stopped, no changed function may be on any thread's stack, the new code is mapped beside the old and each old entry jumps to its new version. Anything unsafe is refused with the reason. It is a development tool: a hot-swapped run is never counted as a pass.":
    "يُقارَن البناءان القديم والجديد دالةً دالة. يُوقَف كل خيط في البرامج، ولا يجوز أن تكون أي دالة متغيّرة على مكدّس أي خيط، وتُربط الشيفرة الجديدة بجوار القديمة ويقفز كل مدخل قديم إلى نسخته الجديدة. وكل ما ليس آمنًا يُرفض مع ذكر السبب. إنها أداة تطوير: التشغيل المبدَّل حيًّا لا يُحتسب نجاحًا أبدًا.",
  "A running gala serving SSH and Nginx updates its system image as well as its kernel, and every connection and session goes on.":
    "نظام gala جارٍ يخدم SSH وNginx يحدّث صورة نظامه ونواته معًا، وتستمر كل الاتصالات والجلسات.",
  "The kernel half is the handover above. What it adds: carrying jobs, pipes in mid-request and pseudo consoles across a handover, and restarting user-mode processes one at a time onto a new system image.":
    "نصف النواة هو التسليم الموصوف أعلاه. وما يضيفه هذا: نقل المهام والأنابيب في منتصف الطلب ووحدات التحكم الزائفة عبر التسليم، وإعادة تشغيل عمليات وضع المستخدم واحدة تلو الأخرى على صورة نظام جديدة.",
  "gala snapshot freezes one program and its children; gala restore starts it again, here or, exported as one file, on another machine, where its windows open on the new desktop.":
    "يُجمّد gala snapshot برنامجًا واحدًا وأبناءه؛ ويعيد gala restore تشغيله، هنا أو على جهاز آخر بعد تصديره ملفًّا واحدًا، فتُفتح نوافذه على سطح المكتب الجديد.",
  "A program snapshot is the handover's record cut down to one process tree: its memory, threads, handles, windows and sockets. Exports are signed and encrypted to their target, since a program's memory holds its secrets.":
    "لقطة البرنامج هي سجلّ التسليم مقتصرًا على شجرة عمليات واحدة: ذاكرتها وخيوطها ومقابضها ونوافذها ومقابسها. وتُوقَّع الصادرات وتُشفَّر لوجهتها، لأن ذاكرة البرنامج تحوي أسراره.",
  "A kernel handover, step by step":
    "تسليم النواة، خطوة بخطوة",
  "How a new kernel takes over a running machine. The programs see a pause, not a restart.":
    "كيف تتسلّم نواة جديدة جهازًا جاريًا. ترى البرامج توقفًا مؤقتًا، لا إعادة تشغيل.",
  "The steps of a kernel handover":
    "خطوات تسليم النواة",
  "Load the new kernel":
    "تحميل النواة الجديدة",
  "its image is checked against its signature first":
    "يُتحقّق من صورتها مقابل توقيعها أولًا",
  "Quiesce":
    "التسكين",
  "every thread stops where it can safely stop; a blocked call is noted for later":
    "يتوقف كل خيط حيث يمكنه التوقف بأمان؛ ويُدوَّن الاستدعاء المحجوب لوقت لاحق",
  "Write the record":
    "كتابة سجلّ الحالة",
  "processes, memory, handles, sockets, the clock: versioned data":
    "العمليات، والذاكرة، والمقابض، والمقابس، والساعة: بيانات ذات إصدار",
  "Jump":
    "القفز",
  "straight into the new kernel, no firmware or bootloader":
    "مباشرةً إلى النواة الجديدة، دون البرنامج الثابت أو مُحمّل الإقلاع",
  "Rebuild":
    "إعادة البناء",
  "the record is read, older formats too; memory stays in place":
    "يُقرأ سجلّ الحالة، بصيغه الأقدم أيضًا؛ وتبقى الذاكرة في مكانها",
  "Carry on":
    "المتابعة",
  "blocked calls are reissued and connections stay open":
    "يُعاد إصدار الاستدعاءات المحجوبة وتبقى الاتصالات مفتوحة",
  "Anything the record cannot carry yet makes the handover refuse, and the old kernel keeps running, with the reason in its log.":
    "كل ما لا يستطيع سجلّ الحالة نقله بعد يجعل التسليم يُرفض، وتواصل النواة القديمة عملها، مع ذكر السبب في سجل أحداثها.",
  "Next: a program that moves between machines":
    "التالي: برنامج ينتقل بين الأجهزة",
  "The same record, cut down to one program. Planned; the commands are those the roadmap names.":
    "سجلّ الحالة نفسه، مقتصرًا على برنامج واحد. مُخطّط؛ والأوامر هي التي تسمّيها خارطة الطريق.",
  "Freezing a program and starting it on another machine":
    "تجميد برنامج وتشغيله على جهاز آخر",
  "gala snapshot":
    "gala snapshot",
  "the program and its children freeze at a quiet point":
    "يتجمّد البرنامج وأبناؤه عند نقطة هادئة",
  "export":
    "export",
  "one file: memory, threads, handles, windows; signed and encrypted":
    "ملف واحد: الذاكرة، والخيوط، والمقابض، والنوافذ؛ موقّع ومشفّر",
  "import":
    "import",
  "version, digests and signature checked":
    "يُتحقّق من الإصدار والملخّصات والتوقيع",
  "gala restore":
    "gala restore",
  "it runs on, its windows on the new desktop":
    "يتابع عمله، ونوافذه على سطح المكتب الجديد",
  "Making rare bugs ordinary":
    "جعل الأخطاء النادرة عادية",
  "The same idea pointed at bugs: a failure is made to happen on demand, and when it happens, it explains itself.":
    "الفكرة نفسها موجّهة إلى الأخطاء: يُستحضر الفشل عند الطلب، وحين يحدث يشرح نفسه.",
  "One thread runs at a time, a seeded random choice picks which, and time is virtual. A race that shows up once repeats every time from its seed.":
    "يعمل خيط واحد في كل مرة، ويختار خيارٌ عشوائي ذو بذرة أيّها، والوقت افتراضي. وأي تسابق يظهر مرة واحدة يتكرر في كل مرة انطلاقًا من بذرته.",
  "The approach FoundationDB and TigerBeetle use, applied to Windows programs in gala-um.":
    "النهج الذي تتبعه FoundationDB وTigerBeetle، مطبّقًا على برامج Windows في gala-um.",
  "A run's boot time, clock readings and random numbers are recorded and played back. The clock can be set and moved while programs run, their timers following it, and the disk can be made slow on purpose.":
    "يُسجَّل وقت إقلاع التشغيل وقراءات الساعة والأرقام العشوائية ثم تُعاد. ويمكن ضبط الساعة وتحريكها أثناء عمل البرامج فتتبعها مؤقّتاتها، ويمكن إبطاء القرص عمدًا.",
  "Wrappers at the device and service boundaries (the clock, the random source, the disk), so a test can put the system in a state that is hard to reach for real.":
    "أغلفة عند حدود الأجهزة والخدمات (الساعة، ومصدر العشوائية، والقرص)، كي يضع الاختبار النظام في حالة يصعب بلوغها فعليًا.",
  "Memory allocations, physical pages, disk requests, network sends and page-file writes fail on purpose, every nth time or at random from a seed.":
    "تفشل عمليات تخصيص الذاكرة والصفحات الفعلية وطلبات القرص وعمليات الإرسال الشبكي والكتابة إلى ملف الصفحات عمدًا، كل n مرة أو عشوائيًا انطلاقًا من بذرة.",
  "Every allocation in the kernel can fail, so every failure path is exercised rather than trusted.":
    "كل عملية تخصيص في النواة قابلة للفشل، فيُختبر كل مسار فشل بدل الوثوق به.",
  "Every system call, information class, flag or DLL function a program reached that gala does not implement yet is counted and listed at the end of the run. No gap stays hidden behind a crash elsewhere.":
    "كل استدعاء نظام أو فئة معلومات أو راية أو دالة DLL يصل إليها برنامج ولم تُنفّذها gala بعد يُحصى ويُدرج في نهاية التشغيل. لا تبقى أي ثغرة مخفية خلف انهيار في موضع آخر.",
  "Ranked by how often each was hit, the list is the work queue for the next program.":
    "مرتّبةً حسب عدد مرات الوصول إلى كل منها، تصبح القائمة جدول العمل للبرنامج التالي.",
  "A stuck CPU is caught by a watchdog, and a crash writes its message, backtrace and last events to the disk, where the next boot finds and prints them.":
    "يرصد مؤقت مراقبة أي معالج عالق، ويكتب الانهيار رسالته وتتبّع المكدس وآخر الأحداث على القرص، حيث يجدها الإقلاع التالي ويطبعها.",
  "An always-on flight recorder keeps each CPU's last 256 system calls and exits, at the cost of a few stores each.":
    "يحتفظ مسجّل رحلة يعمل دائمًا بآخر 256 استدعاء نظام وخروجًا لكل معالج، بكلفة بضع عمليات كتابة لكل منها.",
  "Two locks taken in opposite orders on two paths are reported the first time the inversion is seen, before they ever deadlock.":
    "يُبلَّغ عن قفلين يُؤخذان بترتيبين متعاكسين في مسارين منذ أول مرة يُرصد فيها هذا الانعكاس، قبل أن يتسبّبا في أي جمود.",
  "On in debug kernels, host tests and gala-um, so CI catches an inversion even when the timing never lines up.":
    "مُفعّل في نوى التنقيح واختبارات المضيف وgala-um، فيكشف CI الانعكاس حتى حين لا يتوافق التوقيت أبدًا.",
  "The components":
    "المكوّنات",
  "The pieces gala is built from, layer by layer. Where a piece is partly done, the done part and the rest are listed apart.":
    "الأجزاء التي بُنيت منها gala، طبقةً طبقة. حين يكتمل جزء جزئيًا، يُدرج القسم المكتمل والباقي كلٌّ على حدة.",
  "The kernel core":
    "لبّ النواة",
  "gala's own design, owing nothing to Windows. Everything above it is built on these pieces, and they are free to change.":
    "تصميم gala الخاص، لا يدين لـ Windows بشيء. كل ما فوقه مبني على هذه الأجزاء، وهي حرّة في التغيّر.",
  "Limine loads the kernel from a hybrid image that starts on UEFI and BIOS PCs, from a CD, a disk or a USB stick, and by UEFI on ARM64; the installer puts gala onto a disk that then boots by itself.":
    "يحمّل Limine النواة من صورة هجينة تُقلع على الحواسيب بنظامَي UEFI وBIOS، من قرص مضغوط أو قرص صلب أو ذاكرة USB، وعبر UEFI على ARM64؛ ويضع المثبّت gala على قرصٍ يُقلع منه بعد ذلك بنفسه.",
  "Everything processor-specific sits behind one interface: x86_64, and aarch64, which boots to a desktop on QEMU's virt machine and runs ARM64, x64 and 32-bit x86 Windows programs and Linux ones there. Real ARM64 boards are next.":
    "كل ما يخص المعالج يقبع خلف واجهة واحدة: x86_64، وaarch64 التي تُقلع حتى سطح المكتب على آلة virt في QEMU وتشغّل هناك برامج Windows لـ ARM64 وx64 وx86 ذات 32 بت، وبرامج Linux أيضًا. وتأتي بعدها لوحات ARM64 الحقيقية.",
  "Physical frames, page tables, address spaces with demand-zero paging, guard pages and copy-on-write. Every allocation can fail without the kernel panicking.":
    "الإطارات الفيزيائية وجداول الصفحات وفضاءات العناوين مع ترحيل الصفحات الصفرية عند الطلب والصفحات الحارسة والنسخ عند الكتابة. يمكن لأي تخصيص أن يفشل دون أن تنهار النواة.",
  "Kernel stacks, context switches and the scheduler, on every CPU, with priorities and affinity as Windows programs set them.":
    "مكدسات النواة وتبديل السياق والمُجدول، على كل معالج، مع الأولويات والتقارب كما تضبطها برامج Windows.",
  "The CPU's counter is calibrated against a reference timer and checked against the real-time clock, so the whole system agrees on the time.":
    "يُعايَر عدّاد المعالج مقابل مؤقت مرجعي ويُتحقّق منه مقابل ساعة الوقت الحقيقي، فيتّفق النظام كله على الوقت.",
  "C: as a case-insensitive file system with Windows' share modes, kept on a virtio, NVMe or AHCI disk as a log that is replayed at the next boot, written back lazily; every disk the machine has is driven and named as Windows names it.":
    "C: نظام ملفات غير حسّاس لحالة الأحرف مع أنماط المشاركة في Windows، محفوظ على قرص virtio أو NVMe أو AHCI كسجل يُعاد تنفيذه عند الإقلاع التالي، ويُكتب بشكل مؤجّل؛ ويُشغَّل كل قرص في الجهاز ويُسمّى كما يسمّيه Windows.",
  "A virtio network card and USB Ethernet adapters (CDC-ECM or NCM), several at once, and a TCP/IP stack (smoltcp), with loopback. TCP and UDP, IPv4 and the IPv6 loopback; the address static or from DHCP.":
    "بطاقة شبكة virtio ومحوّلات إيثرنت USB ‏(CDC-ECM أو NCM)، عدة منها في آن واحد، ومكدس TCP/IP ‏(smoltcp)، مع الحلقة الراجعة. TCP وUDP، وIPv4 والحلقة الراجعة في IPv6؛ والعنوان ثابت أو من DHCP.",
  "The firmware's framebuffer in whatever pixel format and size it comes (32-, 24- and 16-bit pixels, 800x600 to 4K), or a virtio-gpu, scaled as Windows would scale it (100 to 200%, chosen from the panel's size, and changed with gala display scale): programs that do not know about scaling are drawn larger, the others draw at the screen's DPI. A PS/2 or USB keyboard and mouse, a tablet, and a touch screen whose contacts programs get as Windows' pointer and touch messages.":
    "مخزن إطارات البرنامج الثابت بأي صيغة بكسل وأي حجم يأتي بهما (بكسلات من 32 و24 و16 بت، من 800x600 إلى 4K)، أو virtio-gpu، بتحجيم كما يحجّمه Windows (من 100 إلى 200%، يُختار من مقاس اللوحة ويُغيَّر بالأمر gala display scale): البرامج التي لا تعرف التحجيم تُرسَم أكبر، والأخرى ترسم بدقة الشاشة. ولوحة مفاتيح وفأرة PS/2 أو USB، ولوح رسم، وشاشة لمس تصل لمساتها إلى البرامج رسائلَ مؤشر ولمس كما في Windows.",
  "The running kernel hands the machine to a new kernel image without a reboot, a newer build included, and the programs keep running: blocked threads are reissued, open TCP and UDP connections survive, a desktop's windows stay where they were with their pixels, messages in flight and keys held, a Command Prompt keeps what it shows and what was being typed, the registry keys programs hold stay open, their change notifications pending, the clipboard keeps what was copied, a sandbox's own window stations and desktops stay with their windows, remote assistance goes on with the helper still seeing and controlling the desktop, a window's composition layers stay over what its program painted, the taskbar's network icon stays connected with the programs watching Wi-Fi still told of every change, and on a virtio-gpu the screen keeps its picture through it. Linux programs come across too, with their open files, pipes and memfds and what is in them, the files they map into memory (a dynamically linked program's libraries among them), TCP listeners and connections with their bytes in flight, pseudo-terminals with what was typed and the shell's controlling terminal, unix sockets (those named by a path with their socket files) with their queued messages and the descriptors in flight, epoll sets, inotify watches with the events not read yet, timers, signals, children and the pidfds watching them: a call one was blocked in is made again, keeping its deadline. Only the updater may ask for a handover, and only to the release it staged.":
    "تسلّم النواة العاملة الجهاز إلى صورة نواة جديدة دون إعادة تشغيل، حتى لو كانت إصدارًا أحدث، وتستمر البرامج في العمل: تُعاد الطلبات المعلّقة للخيوط المحجوبة، وتبقى اتصالات TCP وUDP المفتوحة، وتبقى نوافذ سطح المكتب في أماكنها بصورها ورسائلها الجارية ومفاتيحها المضغوطة، ويحتفظ موجّه الأوامر بما يعرضه وبما كان يُكتب فيه، وتبقى مفاتيح السجل التي تحملها البرامج مفتوحة وإشعارات تغييرها معلّقة، وتحتفظ الحافظة بما نُسخ إليها، وتبقى محطات النوافذ وأسطح المكتب الخاصة بصندوق العزل بنوافذها، وتستمر المساعدة عن بُعد والمساعِد لا يزال يرى سطح المكتب ويتحكّم فيه، وتبقى طبقات التركيب في النافذة فوق ما رسمه برنامجها، وتبقى أيقونة الشبكة في شريط المهام متصلة وتظل البرامج التي تراقب Wi-Fi تُبلَّغ بكل تغيير، وتحتفظ الشاشة على virtio-gpu بصورتها طوال التسليم. وتنتقل برامج Linux أيضًا بملفاتها المفتوحة وأنابيبها وملفات memfd وما فيها، والملفات التي تعيّنها في الذاكرة (ومنها مكتبات البرنامج المربوط ديناميكيًا)، ومقابس TCP المستمعة واتصالاتها بالبايتات التي في طريقها، والطرفيات الوهمية بما كُتب فيها والطرفية المتحكِّمة للصدفة، ومقابس unix (والمسمّاة بمسار مع ملفاتها) برسائلها المنتظرة والواصفات التي في طريقها، ومجموعات epoll، ومراقبات inotify بأحداثها التي لم تُقرأ بعد، والمؤقتات، والإشارات، والعمليات الأبناء وواصفات pidfd التي تراقبها: ويُعاد النداء الذي كان أحدها محجوبًا فيه مع الحفاظ على مهلته. ولا يطلب التسليمَ إلا المحدِّث، ولا يكون إلا إلى الإصدار الذي جهّزه.",
  "A Linux program's windows, jobs, pipe and completion-port requests in flight, IPv6 and raw sockets. While a program uses one of these, a handover refuses and says why.":
    "نوافذ برامج Linux، والمهام، وطلبات الأنابيب ومنافذ الإكمال الجارية، وIPv6 والمقابس الخام. ما دام برنامج يستخدم أحدها، يرفض التسليم ويذكر السبب.",
  "Every boot file is checked against its hash, an Ed25519-signed manifest is checked by the kernel and before every handover, and a rollback floor refuses older images. The releases on the update feed are signed with one release key, which their kernels trust, and numbered in order; each release carries both machines' files, x86_64's and aarch64's, under one number. The images offered for download, x86_64's and aarch64's, are the feed's latest release, signed and numbered the same way.":
    "يُتحقّق من كل ملف إقلاع مقابل بصمته، وتتحقّق النواة من بيان موقّع بـ Ed25519 قبل كل تسليم أيضًا، ويرفض حدّ أدنى للتراجع الصور الأقدم. والإصدارات في قناة التحديثات موقّعة بمفتاح إصدار واحد تثق به نوى تلك الإصدارات، ومرقّمة بالترتيب؛ ويحمل كل إصدار ملفات الآلتين، x86_64 وaarch64، تحت رقم واحد. والصور المتاحة للتنزيل، صورة x86_64 وصورة aarch64، هي أحدث إصدار في القناة، موقّعة ومرقّمة بالطريقة نفسها.",
  "The chain of trust started from the firmware's own keys.":
    "سلسلة الثقة بدءًا من مفاتيح البرنامج الثابت نفسه.",
  "The Windows personality":
    "شخصية Windows",
  "This layer makes programs believe they are on Windows 11. It reproduces what programs can observe at the system call boundary, and nothing of Windows' internals.":
    "تجعل هذه الطبقة البرامج تعتقد أنها تعمل على Windows 11. فهي تعيد إنتاج ما تلاحظه البرامج عند حدّ استدعاءات النظام، ولا شيء من داخليات Windows.",
  "Windows' system calls on top of the core: objects and handles, processes, threads and jobs, virtual memory and sections, files and pipes, waits and timers, consoles.":
    "استدعاءات نظام Windows فوق اللبّ: الكائنات والمقابض، والعمليات والخيوط والمهام، والذاكرة الافتراضية والأقسام، والملفات والأنابيب، والانتظار والمؤقتات، ووحدات التحكم.",
  "ntdll, kernel32, user32, gdi32, ws2_32, ole32, shell32, crypt32 and more than eighty others, written from documentation. Programs load the libraries they expect.":
    "ntdll وkernel32 وuser32 وgdi32 وws2_32 وole32 وshell32 وcrypt32 وأكثر من ثمانين مكتبة أخرى، مكتوبة انطلاقًا من التوثيق. تحمّل البرامج المكتبات التي تتوقعها.",
  "Keys, values, notifications and access checks, seeded at boot and kept on disk.":
    "المفاتيح والقيم والإشعارات وفحوص الوصول، تُهيّأ عند الإقلاع وتُحفظ على القرص.",
  "Access tokens, security descriptors with Windows' defaults on the system's files and keys, access checks on every open, UAC elevation, LSA logons, user profiles, sessions, integrity levels.":
    "رموز الوصول وواصفات الأمان بإعدادات Windows الافتراضية على ملفات النظام ومفاتيحه، وفحوص الوصول عند كل فتح، ورفع الصلاحيات عبر UAC، وتسجيلات دخول LSA، وملفات تعريف المستخدمين، والجلسات، ومستويات السلامة.",
  "A service control manager: services start at boot, are restarted when they die, and answer their installers' calls.":
    "مدير للتحكم في الخدمات: تبدأ الخدمات عند الإقلاع، ويُعاد تشغيلها حين تتوقف، وتستجيب لاستدعاءات مثبّتيها.",
  "Schannel with TLS 1.2 and 1.3, client and server, plus winhttp, wininet and the certificate chain engine.":
    "Schannel مع TLS 1.2 و1.3، للعميل والخادم، إضافةً إلى winhttp وwininet ومحرّك سلاسل الشهادات.",
  "x86 programs run as on 64-bit Windows, through a 32-bit ntdll, kernel32, C runtime, user32 and gdi32.":
    "تعمل برامج x86 كما على Windows بمعمارية 64 بت، عبر ntdll وkernel32 ومكتبة تشغيل C وuser32 وgdi32 بمعمارية 32 بت.",
  "GDI, Direct2D's shapes and WIC's images drawn in software, OpenGL and Vulkan on Mesa's llvmpipe and lavapipe, shown through a virtio-gpu.":
    "GDI وأشكال Direct2D وصور WIC مرسومة برمجيًا، وOpenGL وVulkan على llvmpipe وlavapipe من Mesa، معروضة عبر virtio-gpu.",
  "Direct3D over Vulkan through DXVK and vkd3d-proton, in software first. Direct3D 11 works through DXVK on lavapipe: a device and a swap chain clear, copy and present into a window on the desktop, and one device can hand a texture to another the way Office draws its panes. Drawing with shaders comes next, then Direct3D 9, 10 and 12.":
    "Direct3D فوق Vulkan عبر DXVK وvkd3d-proton، برمجيًا أولًا. يعمل Direct3D 11 عبر DXVK على lavapipe: جهاز وسلسلة تبديل يمسحان وينسخان ويعرضان داخل نافذة على سطح المكتب، ويستطيع جهاز أن يمنح نسيجًا لجهاز آخر كما يرسم Office ألواحه. يليه الرسم بالمظلّلات، ثم Direct3D 9 و10 و12.",
  "Drawing and presenting on a real or virtual graphics card instead of the processor.":
    "الرسم والعرض على بطاقة رسوميات حقيقية أو افتراضية بدلًا من المعالج.",
  "The Linux personality":
    "شخصية Linux",
  "A second system call layer on the same core. Linux programs run beside Windows ones and share the same files, scheduler and screen.":
    "طبقة استدعاءات نظام ثانية على اللبّ نفسه. تعمل برامج Linux بجانب برامج Windows وتتشارك معها الملفات والمُجدول والشاشة.",
  "Static and dynamically linked (glibc) programs: fork and exec, signals, threads and futexes, epoll, TCP and Unix sockets, shared memory and memfd. Each test's output must match real Linux.":
    "البرامج المربوطة ساكنًا وديناميكيًا (glibc): fork وexec، والإشارات، والخيوط وfutex، وepoll، ومقابس TCP وUnix، والذاكرة المشتركة وmemfd. يجب أن يطابق ناتج كل اختبار نظام Linux الحقيقي.",
  "Job control (stopping and continuing, process groups), vfork, ptys, /proc, and Linux's hard and symbolic links seen from Windows programs.":
    "التحكم في المهام (الإيقاف والاستئناف، ومجموعات العمليات)، وvfork، والطرفيات الزائفة، و/proc، وروابط Linux الصلبة والرمزية كما تراها برامج Windows.",
  "Built into the kernel. GTK programs such as GIMP and Inkscape open their windows on the same desktop as Windows programs.":
    "مدمج في النواة. تفتح برامج GTK مثل GIMP وInkscape نوافذها على سطح المكتب نفسه الذي تستخدمه برامج Windows.",
  "Older X11 programs run through a rootless Xwayland, with gala as the window manager.":
    "تعمل برامج X11 الأقدم عبر Xwayland بلا جذر، وgala هي مدير النوافذ.",
  "Ubuntu roots in the start menu, wsl.exe, and \\\\wsl.localhost paths visible to every Windows program.":
    "جذور Ubuntu في قائمة ابدأ، وwsl.exe، ومسارات \\\\wsl.localhost مرئية لكل برامج Windows.",
  "shasha, the desktop":
    "shasha، سطح المكتب",
  "shasha (Arabic for “screen”) is gala's graphical shell. Everything it does can also be done with the gala command, and a server never starts it.":
    "shasha (بالعربية «شاشة») هي الواجهة الرسومية لـ gala. كل ما تفعله يمكن فعله أيضًا بالأمر gala، ولا يشغّلها الخادم أبدًا.",
  "Windows, a taskbar, a start menu with search whose tiles start their programs with arguments and in the folder Windows shortcuts give them (Command Prompt in the user's own folder), snapping, wallpapers, UI Automation for testers and screen readers.":
    "النوافذ، وشريط المهام، وقائمة ابدأ مع البحث تشغّل مربعاتها برامجها مع وسائطها وفي المجلد الذي تعطيه إياها اختصارات Windows (موجّه الأوامر في مجلد المستخدم نفسه)، والإلصاق، وخلفيات الشاشة، وUI Automation للمختبرين وقارئات الشاشة.",
  "One list for Windows and Linux processes alike, Linux ones grouped by distribution, with CPU, memory, performance graphs and “Not responding”, an End task button that works on either kind, a Statistics view with every thread's percentiles and what it is waiting on, and a Copy button that puts a view on the clipboard as text.":
    "قائمة واحدة لعمليات Windows وLinux على حدّ سواء، تُجمّع عمليات Linux حسب التوزيعة، مع المعالج والذاكرة ورسوم الأداء و«لا يستجيب»، وزر «إنهاء المهمة» يعمل على النوعين، وعرض «الإحصائيات» مع مئينات كل خيط وما ينتظره، وزر «نسخ» ينقل العرض إلى الحافظة نصًا.",
  "A process's threads with their stacks, its open handles, and a dump file, from the task manager.":
    "خيوط العملية مع مكدساتها، ومقابضها المفتوحة، وملف تفريغ، من مدير المهام.",
  "One tree for the Windows drives and each Linux distribution, with search, copy, paste, rename, delete, properties with Linux permissions, and folders that update live.":
    "شجرة واحدة لمحركات أقراص Windows ولكل توزيعة Linux، مع البحث والنسخ واللصق وإعادة التسمية والحذف، والخصائص مع أذونات Linux، ومجلدات تتحدّث مباشرة.",
  "The Desktop folder and the Recycle Bin, context menus, the Open and Save dialogs programs use, drag and drop with progress, and thumbnails.":
    "مجلد سطح المكتب وسلة المحذوفات، وقوائم السياق، ومربعا حوار الفتح والحفظ اللذان تستخدمهما البرامج، والسحب والإفلات مع شريط التقدّم، والصور المصغّرة.",
  "gala's conhost.exe and cmd.exe: console windows on the desktop, the Command Prompt's interactive prompt (cd, dir, set, type, programs, pipelines), pseudo consoles for SSH logins, and a console window for a program that is already running (gala console attach).":
    "conhost.exe وcmd.exe الخاصان بـ gala: نوافذ وحدة التحكم على سطح المكتب، وسطر الأوامر التفاعلي في موجه الأوامر (cd وdir وset وtype وتشغيل البرامج والأنابيب)، ووحدات تحكم زائفة لتسجيلات الدخول عبر SSH، ونافذة وحدة تحكم لبرنامج يعمل بالفعل (gala console attach).",
  "Services in session 0 and users in their own, as on Windows: each session with its own desktop, window stations and named objects, SSH logins, and the screen switched between sessions.":
    "الخدمات في الجلسة 0 والمستخدمون في جلساتهم الخاصة، كما في Windows: لكل جلسة سطح مكتبها ومحطات نوافذها وكائناتها المسمّاة، وتسجيلات الدخول عبر SSH، وتبديل الشاشة بين الجلسات.",
  "gala's RDP server: each user gets their own session over Remote Desktop, with network level authentication, the desktop (sent compressed, and only when it changes), the keyboard and the mouse, and a reconnect finds the session as it was left. Windows' own Remote Desktop Connection (mstsc) and FreeRDP connect today; the Windows App on other systems is next, then a session manager and sessions carried across a handover.":
    "خادم RDP الخاص بـ gala: لكل مستخدم جلسته الخاصة عبر «سطح المكتب البعيد»، مع المصادقة على مستوى الشبكة، وسطح المكتب (يُرسل مضغوطًا، وفقط حين يتغير) ولوحة المفاتيح والفأرة، وإعادة الاتصال تجد الجلسة كما تُركت. يتصل اليوم «الاتصال بسطح المكتب البعيد» الخاص بـ Windows (mstsc) وFreeRDP؛ وWindows App على الأنظمة الأخرى هو الخطوة التالية، ثم مدير جلسات وجلسات تنتقل عبر التسليم.",
  "Sharing with a browser":
    "المشاركة مع متصفّح",
  "gala's own virtual machine program lets one person in from a web page: you send them a link, they send a text back, and each types the six digits the other reads out. The two computers then talk directly over WebRTC, with no server and no relay between them; where their networks do not allow that, both are told. While they are in, the window's title says so.":
    "برنامج الآلة الافتراضية الخاص بـ gala يتيح لشخص واحد الدخول من صفحة ويب: ترسل إليه رابطًا، فيعيد إليك نصًّا، ثم يكتب كلٌّ منكما الأرقام الستة التي يقرؤها الآخر. بعد ذلك يتصل الحاسوبان مباشرةً عبر WebRTC، بلا خادم ولا وسيط بينهما؛ وإن لم تسمح شبكتاهما بذلك أُخبر الطرفان. وما دام الزائر متصلًا يذكر عنوان النافذة ذلك.",
  "In progress now":
    "قيد العمل الآن",
  "The two large efforts under way. Filled dots are done, a ringed dot is being worked on, and hollow dots come later.":
    "الجهدان الكبيران الجاريان. النقاط الممتلئة مكتملة، والنقطة ذات الحلقة قيد العمل، والنقاط المجوّفة تأتي لاحقًا.",
  "Microsoft Office":
    "Microsoft Office",
  "Word, Excel and PowerPoint as Microsoft ships them through Click-to-Run, then the new Outlook. Before any work started, every DLL and function the three apps import was surveyed and ranked against what gala has. That survey sets the order of the work.":
    "Word وExcel وPowerPoint كما توزّعها Microsoft عبر Click-to-Run، ثم Outlook الجديد. قبل بدء أي عمل، حُصرت كل مكتبة DLL ودالة تستوردها التطبيقات الثلاثة ورُتّبت مقابل ما تملكه gala. هذا الحصر يحدّد ترتيب العمل.",
  "Survey what Office imports":
    "حصر ما يستورده Office",
  "1486 files, ranked against gala":
    "1486 ملفًا، مرتّبة مقابل gala",
  "Install with Microsoft's own installer":
    "التثبيت بمثبّت Microsoft نفسه",
  "Click-to-Run onto gala's disk":
    "Click-to-Run على قرص gala",
  "Word and Excel start":
    "Word وExcel يبدآن",
  "their processes load and run":
    "عملياتهما تُحمَّل وتعمل",
  "Word and Excel windows":
    "نوافذ Word وExcel",
  "Word's frame and its dialog are on screen; the dialog's own picture is still not carried onto it":
    "إطار Word ومربع حواره ظاهران على الشاشة؛ أمّا صورة مربع الحوار نفسها فلم تُنقل إليه بعد",
  "Shapes and images":
    "الأشكال والصور",
  "Direct2D and WIC in software":
    "Direct2D وWIC برمجيًا",
  "Text in Direct2D":
    "النص في Direct2D",
  "through DirectWrite":
    "عبر DirectWrite",
  "Direct3D 11 in software":
    "Direct3D 11 برمجيًا",
  "DXVK over Mesa's lavapipe presents and shares textures; shaders next":
    "DXVK فوق lavapipe من Mesa يعرض ويشارك الأنسجة؛ المظلّلات تاليًا",
  "The new Outlook":
    "Outlook الجديد",
  "WebView2 and MSIX packages":
    "WebView2 وحزم MSIX",
  "ARM64":
    "ARM64",
  "Moving gala to a second processor architecture. Because everything processor-specific already sat behind one seam, this is a port and not a rewrite. The aarch64 kernel boots to a desktop on QEMU's virt machine, where Windows programs for ARM64, x64 and x86 and Linux programs run.":
    "نقل gala إلى معمارية معالج ثانية. ولأن كل ما يخص المعالج كان معزولًا أصلًا خلف واجهة واحدة، فهذا نقلٌ لا إعادة كتابة. تُقلع نواة aarch64 حتى سطح المكتب على آلة virt في QEMU، وتعمل عليها برامج Windows لـ ARM64 وx64 وx86 وبرامج Linux.",
  "Boot, page tables, exceptions":
    "الإقلاع وجداول الصفحات والاستثناءات",
  "its own tables, faults reported":
    "جداولها الخاصة، والأعطال تُبلَّغ",
  "Interrupts, timer, threads":
    "المقاطعات والمؤقّت والخيوط",
  "GICv3, the generic timer, scheduler":
    "GICv3 والمؤقّت العام والمُجدول",
  "The second CPU":
    "المعالج الثاني",
  "IPIs and TLB flushes":
    "IPI ومسح TLB",
  "PCI, disk and network":
    "PCI والقرص والشبكة",
  "virtio over ECAM, both ways":
    "virtio عبر ECAM، في الاتجاهين",
  "The clock":
    "الساعة",
  "checked against the PL031 RTC":
    "مُتحقَّق منها مقابل PL031 RTC",
  "The page file":
    "ملف الترحيل",
  "none yet: its page tables do not record writes, which paging out needs":
    "لا يوجد بعد: جداول صفحاته لا تسجّل الكتابة، وهو ما يحتاجه ترحيل الصفحات إلى القرص",
  "User mode":
    "وضع المستخدم",
  "186 x64 test programs and 50 Linux ones pass as ARM64 builds":
    "186 برنامج اختبار x64 و50 برنامجًا لـ Linux تنجح كبُنى ARM64",
  "73 x64 test programs and 41 32-bit x86 ones run on ARM64, translated by the kernel's JIT, chained block to block and kept right when code changes, with its interpreter for the rest":
    "73 برنامج اختبار x64 و41 برنامجًا لـ x86 بـ 32 بت تعمل على ARM64، يترجمها JIT النواة كتلةً بكتلة وتبقى صحيحة حين تتغيّر الشيفرة، ومفسّرها لما تبقّى",
  "x64 programs on ARM":
    "برامج x64 على ARM",
  "binary translation":
    "الترجمة الثنائية",
  "What runs today":
    "ما يعمل اليوم",
  "Each program below is held to a boot scenario, named under it. The test harness boots gala in a virtual machine, runs the program and checks its output against what real Windows (or real Linux) gives.":
    "كل برنامج أدناه مقيّد بسيناريو إقلاع مذكور تحته. تُقلع أداة الاختبار gala في آلة افتراضية، وتشغّل البرنامج وتقارن مخرجاته بما يعطيه Windows الحقيقي (أو Linux الحقيقي).",
  "Windows programs, unmodified":
    "برامج Windows، دون تعديل",
  "an unmodified build opens its window, takes input, exposes its accessibility tree and answers ChromeDriver":
    "نسخة غير معدّلة تفتح نافذتها، وتستقبل الإدخال، وتكشف شجرة إمكانية الوصول، وتجيب ChromeDriver",
  "the HotSpot VM compiles and runs a program, and serves HTTP":
    "آلة HotSpot الافتراضية تترجم برنامجًا وتشغّله، وتخدم HTTP",
  "C# on the JIT and the garbage collector":
    "C# على JIT ومجمّع المهملات",
  "pip installs over HTTPS; asyncio, multiprocessing and numpy":
    "pip يثبّت عبر HTTPS؛ وasyncio وmultiprocessing وnumpy",
  "initdb, then the server answering the host's psql":
    "initdb، ثم الخادم يجيب psql من المضيف",
  "key and password logins, an interactive shell, sftp":
    "تسجيل الدخول بالمفتاح وكلمة المرور، وصدفة تفاعلية، وsftp",
  "master and worker processes, HTTPS with OpenSSL; in the browser too, its page opened in a tab":
    "عملية رئيسية وعمليات عاملة، وHTTPS مع OpenSSL؛ وفي المتصفح أيضًا، تُفتح صفحته في تبويب",
  "goroutines, garbage collection, child processes, net/http":
    "goroutines وجمع المهملات والعمليات الفرعية وnet/http",
  "runs a command and prints its version table":
    "يشغّل أمرًا ويطبع جدول إصداره",
  "compiles C on gala, then compiles itself":
    "يترجم C على gala، ثم يترجم نفسه",
  "compiled on gala; two processes writing one database":
    "مُترجَم على gala؛ عمليتان تكتبان في قاعدة بيانات واحدة",
  "built on gala by its own makefile":
    "مبنيّ على gala بملف makefile الخاص به",
  "serves a site to the host":
    "يخدم موقعًا للمضيف",
  "makes its certificates and serves FTP over TLS":
    "يُنشئ شهاداته ويخدم FTP عبر TLS",
  "drives another program's window through UI Automation":
    "يتحكّم في نافذة برنامج آخر عبر UI Automation",
  "shell scripts, file tools, make; in the browser too, its commands at the Command Prompt":
    "سكربتات الصدفة وأدوات الملفات وmake؛ وفي المتصفح أيضًا، أوامره في موجّه الأوامر",
  "Linux programs":
    "برامج Linux",
  "opens an image, inverts it, exports a file identical to the one real Linux writes":
    "يفتح صورة ويعكس ألوانها ويصدّر ملفًا مطابقًا لما يكتبه Linux الحقيقي",
  "draws an SVG on its canvas and renders it to the same PNG as real Linux":
    "يرسم SVG على لوحته ويحوّله إلى PNG مطابق لما يعطيه Linux الحقيقي",
  "windows drawn and clicked, under Wayland and under X11":
    "نوافذ تُرسم ويُنقر عليها، تحت Wayland وتحت X11",
  "an X11 terminal on a pseudo terminal, through Xwayland":
    "طرفية X11 على طرفية زائفة، عبر Xwayland",
  "the shell and its tools; httpd serving wget":
    "الصدفة وأدواتها؛ وhttpd يخدم wget",
  "On the screen":
    "على الشاشة",
  "The start menu":
    "قائمة ابدأ",
  "Pinned apps install on first click; Linux distributions sit beside them.":
    "التطبيقات المثبّتة في القائمة تُنصَّب عند أول نقرة، وتوزيعات Linux بجانبها.",
  "GIMP":
    "GIMP",
  "A Linux program, through gala's Wayland server, in a desktop window.":
    "برنامج Linux، عبر خادم Wayland في gala، في نافذة على سطح المكتب.",
  "Inkscape":
    "Inkscape",
  "Ubuntu's Inkscape, drawing an SVG on its canvas.":
    "Inkscape من Ubuntu يرسم SVG على لوحته.",
  "Task manager":
    "مدير المهام",
  "The installer":
    "المثبّت",
  "gala setup, the graphical installer that the start menu's “Install gala” opens through UAC, and unattended installs from an answer file put gala onto a whole disk, erasing it, whichever of the machine's disks it is, and the disk then boots gala by itself. Tested in virtual machines on x86_64 and aarch64, not yet on a physical PC; installing beside Windows comes later.":
    "gala setup، والمثبّت الرسومي الذي يفتحه «Install gala» في قائمة ابدأ عبر UAC، والتثبيت دون تدخّل من ملف إجابات: كلها تضع gala على قرص كامل بعد محوه، أيًّا كان من أقراص الجهاز، ثم يُقلع القرص gala بنفسه. مُختبَر في آلات افتراضية على x86_64 وaarch64، لا على حاسوب فعلي بعد؛ ويأتي التثبيت بجوار Windows لاحقًا.",
  "The gala command, as tools for AI":
    "أمر gala أدواتٍ للذكاء الاصطناعي",
  "Every command described once, which gives the command line, its help and an MCP server: gala mcp lets an AI client call the commands that read (windows, processes, packages, gap reports). The ones that change the machine come next, each confirmed by gala itself.":
    "كل أمر موصوف مرة واحدة، ومن هذا الوصف يأتي سطر الأوامر ومساعدته وخادم MCP: يتيح gala mcp لعميل ذكاء اصطناعي استدعاء الأوامر التي تقرأ فقط (النوافذ والعمليات والحزم وتقارير الثغرات). وتأتي بعدها الأوامر التي تغيّر الجهاز، ويؤكّد gala نفسه كلًّا منها.",
  "Windows apps, background processes and a Linux distribution's processes in one list.":
    "تطبيقات Windows وعمليات الخلفية وعمليات توزيعة Linux في قائمة واحدة.",
  "Performance":
    "الأداء",
  "Both processors, memory, disk and network.":
    "المعالجان والذاكرة والقرص والشبكة.",
  "File explorer":
    "مستكشف الملفات",
  "Browsing a Linux distribution, with the file's Linux permissions.":
    "تصفّح توزيعة Linux، مع صلاحيات Linux للملف.",
  "Xwayland":
    "Xwayland",
  "An X11 xterm, with gala as its window manager.":
    "xterm من X11، وgala مدير نوافذه.",
  "Booting":
    "الإقلاع",
  "قلعة: gala's boot screen.":
    "قلعة: شاشة إقلاع gala.",
  "Planned":
    "مُخطّط",
  "gala micro on a business card":
    "gala micro على بطاقة عمل",
  "a card-sized board with a small colour screen that plays the demonstration by itself when plugged into a phone or a charger, and Mines at the press of a button, to hand out at events":
    "لوحة بحجم البطاقة بشاشة ملوّنة صغيرة، تعرض العرض التوضيحي وحدها حين توصَل بهاتف أو شاحن، وتشغّل Mines بضغطة زر، لتوزيعها في الفعاليات",
  "after Chromium, the stock Edge, and the WebView2 runtime that the new Outlook and many other apps embed":
    "بعد Chromium، متصفح Edge الأصلي، وبيئة تشغيل WebView2 التي يضمّنها Outlook الجديد وتطبيقات كثيرة أخرى",
  "the Windows App on macOS, iOS and Android (mstsc on Windows and FreeRDP connect already), resizable desktops, the clipboard, RemoteApp, sound and drives":
    "Windows App على macOS وiOS وAndroid (يتصل mstsc على Windows وFreeRDP بالفعل)، وأسطح مكتب قابلة لتغيير الحجم، والحافظة، وRemoteApp، والصوت، ومحركات الأقراص",
  "Podman, Docker and Kubernetes in a Linux distribution on gala, used from Windows through Docker's own CLI and Podman for Windows, with no virtual machine":
    "Podman وDocker وKubernetes في توزيعة Linux على gala، تُستخدم من Windows عبر واجهة Docker السطرية نفسها وPodman for Windows، دون آلة افتراضية",
  "x64 code translated to ARM64 on the fly, then 32-bit x86 the same way":
    "شيفرة x64 تُترجم إلى ARM64 أثناء التشغيل، ثم x86 بـ 32 بت بالطريقة نفسها",
  "binder, the Android runtime and software graphics, x86_64 images first":
    "binder وبيئة تشغيل Android والرسوميات البرمجية، بدءًا بصور x86_64",
  "every system action described once, so AI clients can use it as a tool and the start menu can take requests in plain language":
    "كل إجراء في النظام موصوف مرة واحدة، فيستخدمه عملاء الذكاء الاصطناعي أداةً، وتتلقى قائمة ابدأ الطلبات بلغة عادية",
  "winmm's waveOut and DirectSound over WASAPI; USB sticks as disks (USB keyboards, mice and network adapters already work, behind hubs too, and can be plugged in and unplugged; a stick is read and written for the hardware report)":
    "waveOut في winmm وDirectSound فوق WASAPI؛ وذواكر USB أقراصًا (لوحات مفاتيح USB وفئرانها ومحوّلات الشبكة تعمل بالفعل، خلف الموزّعات أيضًا، ويمكن توصيلها وفصلها أثناء التشغيل؛ وتُقرأ الذاكرة ويُكتب إليها من أجل تقرير العتاد)",
  "a tool on Windows shrinks its C: drive, the installer puts gala in the space freed, and the boot menu offers both systems":
    "أداة على Windows تقلّص محرك C: فيها، ويضع المثبّت gala في المساحة المحرَّرة، وتعرض قائمة الإقلاع النظامين كليهما",
  "disk, USB, network and power drivers, so a laptop runs gala and takes every update by itself":
    "مُشغّلات القرص وUSB والشبكة والطاقة، ليشغّل الحاسوب المحمول gala ويتلقى كل تحديث بنفسه",
  "QEMU running inside gala, then gala as the hypervisor behind Linux's /dev/kvm and the Windows Hypervisor Platform":
    "QEMU يعمل داخل gala، ثم gala بوصفه المشرف الافتراضي خلف /dev/kvm في Linux وWindows Hypervisor Platform",
  "Building an operating system is mostly a matter of finding out why something went wrong. Much of gala's code exists to make that fast: one command drives everything, and every failure leaves an explanation behind.":
    "بناء نظام تشغيل هو في معظمه مسألة اكتشاف سبب الخلل. وكثير من شيفرة gala موجود لتسريع ذلك: أمر واحد يدير كل شيء، وكل إخفاق يترك تفسيرًا وراءه.",
  "The loop every change follows":
    "الحلقة التي يتبعها كل تغيير",
  "Build and run":
    "البناء والتشغيل",
  "One driver, cargo xtask, builds the whole system and boots it in a pinned QEMU.":
    "أداة واحدة، cargo xtask، تبني النظام كله وتُقلعه في QEMU بإصدار مثبّت.",
  "the kernel, the DLLs, the test programs and a bootable ISO":
    "النواة ومكتبات DLL وبرامج الاختبار وصورة ISO قابلة للإقلاع",
  "boot it in QEMU with the serial log in the terminal":
    "إقلاعه في QEMU مع سجل الأحداث التسلسلي في الطرفية",
  "an image that runs your own program; write it to a USB stick to boot a PC":
    "صورة تشغّل برنامجك الخاص؛ اكتبها على ذاكرة USB لإقلاع حاسوب",
  "keep a server scenario running and open it in your browser, or ssh in":
    "إبقاء سيناريو خادم قيد التشغيل وفتحه في متصفحك، أو الدخول عبر ssh",
  "build the pinned QEMU once":
    "بناء QEMU المثبّت مرة واحدة",
  "Test":
    "الاختبار",
  "Every feature starts as a test program whose expected output is real Windows'. A scenario boots gala, runs it and checks the output.":
    "تبدأ كل ميزة ببرنامج اختبار مخرجاته المتوقعة هي مخرجات Windows الحقيقي. يُقلع السيناريو gala، ويشغّله ويتحقق من المخرجات.",
  "the whole suite: unit tests, gala-um, record and replay, then every boot scenario":
    "المجموعة كاملة: اختبارات الوحدات وgala-um والتسجيل والإعادة، ثم كل سيناريو إقلاع",
  "only the scenarios whose name matches":
    "السيناريوهات التي يطابق اسمها فقط",
  "the Windows and Linux test programs in gala-um, in seconds rather than minutes":
    "برامج اختبار Windows وLinux في gala-um، في ثوانٍ بدل دقائق",
  "every test program on gala, checked against the same run on Windows 11":
    "كل برنامج اختبار على gala، مقارنًا بالتشغيل نفسه على Windows 11",
  "the Linux test programs against transcripts from real Linux":
    "برامج اختبار Linux مقارنةً بنصوص مسجّلة من Linux الحقيقي",
  "Find out why":
    "اكتشاف السبب",
  "A failure has to explain itself. Every run ends with a ledger of missing functions, and a failed run leaves its log, a triage summary and the state behind.":
    "على الإخفاق أن يفسّر نفسه. ينتهي كل تشغيل بسجلّ للدوال الناقصة، ويترك التشغيل الفاشل سجل أحداثه وملخص فرز والحالة وراءه.",
  "the summary of a failed run: where it stopped and why":
    "ملخص تشغيل فاشل: أين توقف ولماذا",
  "kernel backtraces resolved to functions":
    "تتبّعات مكدّس النواة محلولةً إلى دوال",
  "PNGs of the screen at chosen moments of a run":
    "صور PNG للشاشة في لحظات مختارة من التشغيل",
  "the JSON event stream, the sampling profiler, and a timeline for ui.perfetto.dev":
    "تدفّق الأحداث بصيغة JSON، والمحلّل بأخذ العينات، وخط زمني لـ ui.perfetto.dev",
  "the same events as OpenTelemetry":
    "الأحداث نفسها بصيغة OpenTelemetry",
  "the files a run wrote to C:, read with the kernel's own code":
    "الملفات التي كتبها التشغيل على C:، مقروءةً بشيفرة النواة نفسها",
  "Shake out the rare bugs":
    "اصطياد الأخطاء النادرة",
  "Races and lost wake-ups are hunted on purpose rather than waited for.":
    "تُطارَد حالات السباق والإيقاظ الضائع عمدًا بدل انتظارها.",
  "programs run while allocations and network sends fail on purpose":
    "برامج تعمل بينما تفشل عمليات التخصيص والإرسال الشبكي عمدًا",
  "deterministic simulation: a race found once is replayed from its seed":
    "محاكاة حتمية: سباق اكتُشف مرة يُعاد تشغيله من بذرته",
  "record a run's inputs and play them back":
    "تسجيل مدخلات التشغيل وإعادة تشغيلها",
  "finds allocations that could panic in the kernel's machine code":
    "يعثر على عمليات تخصيص قد تسبّب panic في شيفرة الآلة للنواة",
  "micro-benchmarks, compared with Windows operation by operation":
    "اختبارات أداء دقيقة، مقارنةً بـ Windows عملية بعملية",
  "Long runs":
    "التشغيلات الطويلة",
  "Some failures come half an hour into a run, as with the Office install. Work on them starts from a saved machine instead of a fresh boot.":
    "بعض الإخفاقات تأتي بعد نصف ساعة من التشغيل، كما في تثبيت Office. ويبدأ العمل عليها من آلة محفوظة بدل إقلاع جديد.",
  "save the whole machine when a log line appears":
    "حفظ الآلة كاملة عند ظهور سطر في سجل الأحداث",
  "resume it, as often as you like":
    "استئنافها، كلما شئت",
  "patch changed DLLs or kernel functions into the resumed machine. Never counted as a pass":
    "ترقيع مكتبات DLL أو دوال النواة المعدّلة في الآلة المستأنفة. لا يُحتسب نجاحًا أبدًا",
  "Beside the code":
    "بجانب الشيفرة",
  "the NT layer and the Linux personality built as an ordinary Linux process. Windows test programs and Linux ones that do not fork run in milliseconds, under gdb, perf and sanitizers, with no virtual machine, or through the x86-64 interpreter.":
    "طبقة NT وشخصية Linux مبنيتان كعملية Linux عادية. تعمل برامج اختبار Windows وبرامج Linux التي لا تستدعي fork في أجزاء من الثانية، تحت gdb وperf وأدوات التعقيم، دون آلة افتراضية، أو عبر مفسّر x86-64.",
  "cargo xtask lint before every commit, and CI's Clippy checks before every push, so a problem is caught before it reaches anyone else.":
    "cargo xtask lint قبل كل commit، وفحوص Clippy في CI قبل كل push، فتُكتشف المشكلة قبل أن تصل إلى أي أحد.",
  "Python helpers: the import survey (what a program needs that gala lacks), the Office survey, the Linux roots built from Ubuntu's packages.":
    "أدوات Python مساعدة: مسح الاستيرادات (ما يحتاجه برنامج ويفتقر إليه gala)، ومسح Office، وجذور Linux المبنية من حزم Ubuntu.",
  "runs every test program on a real Windows 11 machine and writes the report that cargo xtask compare reads.":
    "يشغّل كل برنامج اختبار على جهاز Windows 11 حقيقي ويكتب التقرير الذي يقرؤه cargo xtask compare.",
  "the whole suite in a container, for machines that are not Linux.":
    "المجموعة كاملة في حاوية، للأجهزة التي لا تعمل بـ Linux.",
  "every pull request boots every scenario in QEMU and runs the test programs on a Windows runner.":
    "كل طلب سحب يُقلع كل سيناريو في QEMU ويشغّل برامج الاختبار على جهاز اختبار يعمل بـ Windows.",
  "Inside gala":
    "داخل gala",
  "the system's command line: start, list, snap and close windows, set the wallpaper, list and end processes. It reaches everything the desktop does.":
    "سطر أوامر النظام: فتح النوافذ وسردها وترتيبها وإغلاقها، وتعيين الخلفية، وسرد العمليات وإنهاؤها. يصل إلى كل ما يصل إليه سطح المكتب.",
  "installs software from winget's manifests with the vendor's own installer (zip, NSIS, Inno Setup), and upgrades and uninstalls it.":
    "يثبّت البرامج من بيانات winget بمثبّت المورّد نفسه (zip وNSIS وInno Setup)، ويرقّيها ويزيلها.",
  "the task manager and the file explorer, for Windows and Linux alike.":
    "مدير المهام ومستكشف الملفات، لـ Windows وLinux على السواء.",
  "the command prompt, the console host behind every console window and SSH session, and the door into the Linux distributions.":
    "موجّه الأوامر، ومضيف وحدة التحكم خلف كل نافذة وحدة تحكم وجلسة SSH، والباب إلى توزيعات Linux.",
  "Bootable images of the latest build, for a virtual machine or a PC. They are early developer images: they show the kernel booting and running programs, not a desktop to use yet.":
    "صور قابلة للإقلاع من أحدث بناء، لآلة افتراضية أو لحاسوب شخصي. إنها صور مبكرة للمطوّرين: تُظهر النواة وهي تُقلع وتشغّل البرامج، وليست بعدُ سطح مكتب للاستخدام.",
  "about 90 MB":
    "نحو 90 ميغابايت",
  "For PCs and x86_64 virtual machines. A hybrid image: it boots by BIOS or UEFI, from a CD drive or written to a USB stick.":
    "للحواسيب الشخصية والآلات الافتراضية x86_64. صورة هجينة: تُقلع عبر BIOS أو UEFI، من محرك أقراص مدمجة أو بعد كتابتها على ذاكرة USB.",
  "QEMU (the qemu-system-x86 package, or qemu from Homebrew).":
    "QEMU (الحزمة qemu-system-x86، أو qemu من Homebrew).",
  "about 50 MB":
    "نحو 50 ميغابايت",
  "For QEMU's virt machine on ARM64, booted by UEFI. Real ARM64 hardware is not supported yet.":
    "لآلة virt في QEMU على ARM64، بإقلاع عبر UEFI. عتاد ARM64 الحقيقي غير مدعوم بعد.",
  "QEMU and its ARM64 UEFI firmware: QEMU_EFI.fd from the qemu-efi-aarch64 package (in /usr/share/qemu-efi-aarch64/), or edk2-aarch64-code.fd, which comes with QEMU (Homebrew: $(brew --prefix)/share/qemu/).":
    "QEMU والبرنامج الثابت UEFI الخاص به لـ ARM64: الملف QEMU_EFI.fd من الحزمة qemu-efi-aarch64 (في /usr/share/qemu-efi-aarch64/)، أو edk2-aarch64-code.fd الذي يأتي مع QEMU (في Homebrew: $(brew --prefix)/share/qemu/).",
  "Run it in QEMU":
    "شغّلها في QEMU",
  "Needs":
    "المتطلبات",
  "What you will see":
    "ما الذي ستراه",
  "Each image is a developer build of main's latest commit that passed every test: both are the update feed's latest release, made anew with each release. It boots the kernel, assembles C:, and runs a few demonstration programs: a minimal Windows program on both machines, and on x86_64 also a Go program and one that starts a thousand goroutines across both processors. Their output and the kernel's log go to the serial console, which the command's serial option shows in your terminal: expect lines such as “Hello from user mode!” and “gala: boot ok”. Then QEMU's window shows gala's desktop: the taskbar, the clock, and the start menu, which the Windows key or a click on the start button opens. Close QEMU's window, or press Ctrl+C in the terminal, to stop it.":
    "كل صورة بناءٌ للمطوّرين من أحدث إيداع في main اجتاز جميع الاختبارات: كلتاهما أحدث إصدار في قناة التحديثات، تُصنع من جديد مع كل إصدار. تُقلع النواة، وتُجمّع C:، وتشغّل بضعة برامج توضيحية: برنامج Windows بسيطًا على كلتا الآلتين، وعلى x86_64 أيضًا برنامجًا بلغة Go وآخر يُطلق ألف goroutine موزّعة على المعالجين. يذهب خرجها وسجل أحداث النواة إلى الطرفية التسلسلية، التي يعرضها خيار serial في الأمر داخل طرفيتك: توقّع أسطرًا مثل “Hello from user mode!” و“gala: boot ok”. ثم تعرض نافذة QEMU سطح مكتب gala: شريط المهام والساعة وقائمة ابدأ، التي يفتحها مفتاح Windows أو نقرة على زر ابدأ. أغلق نافذة QEMU، أو اضغط Ctrl+C في الطرفية، لإيقافها.",
  "Check the download":
    "تحقّق من التنزيل",
  "Each image has its SHA-256 beside it. In the folder you downloaded both files to:":
    "لكل صورة قيمة SHA-256 بجانبها. في المجلد الذي نزّلت إليه الملفين:",
  "On a real PC":
    "على حاسوب حقيقي",
  "Principles":
    "المبادئ",
  "The rules every contribution is held to.":
    "القواعد التي تلتزم بها كل مساهمة.",
  "Clean room, without exceptions":
    "غرفة نظيفة، بلا استثناءات",
  "Nothing comes from disassembly, decompiled code or leaked source. The sources are public documentation, the Windows Internals books, mingw-w64's headers, Wine and ReactOS, and how real Windows behaves when tested from the outside.":
    "لا شيء مأخوذ من التفكيك أو الشيفرة المُفكّكة أو الشيفرة المسرّبة. المصادر هي التوثيق العام، وكتب Windows Internals، وترويسات mingw-w64، وWine وReactOS، وسلوك Windows الحقيقي عند اختباره من الخارج.",
  "Compatible at the ABI and nowhere else":
    "متوافق على مستوى ABI ولا شيء غيره",
  "Programs see Windows. Under that boundary, memory, scheduling, I/O and drivers are gala's own, so they can be redesigned and tuned.":
    "ترى البرامج Windows. وتحت هذا الحد، الذاكرة والجدولة والإدخال والإخراج والمُشغّلات من تصميم gala الخاص، فيمكن إعادة تصميمها وضبطها.",
  "Tests first, against real Windows":
    "الاختبارات أولًا، مقابل Windows الحقيقي",
  "A piece of work starts as a Windows program whose expected output is Windows 11's. It is seen failing on gala first, and the implementation follows.":
    "يبدأ كل عمل ببرنامج Windows خرجه المتوقع هو خرج Windows 11. يُرى فاشلًا على gala أولًا، ثم يأتي التنفيذ.",
  "The kernel survives running out of memory":
    "النواة تصمد عند نفاد الذاكرة",
  "Every allocation in the kernel can fail. The APIs that would panic instead are banned by lint.":
    "كل عملية حجز للذاكرة في النواة قابلة للفشل. والواجهات البرمجية التي كانت ستُحدث panic بدلًا من ذلك محظورة عبر lint.",
  "unsafe confined to a short list":
    "unsafe محصور في قائمة قصيرة",
  "Only the architecture layer, boot, the heap and the context switch may use unsafe Rust, and every block states why it is sound.":
    "لا يجوز استخدام unsafe في Rust إلا لطبقة المعمارية والإقلاع والكومة وتبديل السياق، وكل كتلة تذكر سبب سلامتها.",
  "Live update designed in":
    "التحديث الحي جزء من التصميم",
  "State held as versioned data, system calls that can restart, drivers that survive a reset, one clock. These keep a future update without a reboot possible.":
    "حالة محفوظة كبيانات ذات إصدارات، واستدعاءات نظام قابلة للاستئناف، ومُشغّلات تصمد بعد إعادة التعيين، وساعة واحدة. هذه تُبقي التحديث مستقبلًا دون إعادة إقلاع ممكنًا.",
  "A failure explains itself":
    "الفشل يشرح نفسه",
  "Every change ships with the logs, events and saved state that would explain its own failure.":
    "كل تغيير يأتي مع سجلات الأحداث والأحداث والحالة المحفوظة التي تشرح فشله.",
  "Root causes, not wider timeouts":
    "الأسباب الجذرية، لا مهلات أطول",
  "A failure is fixed where it arises. A stopgap is named as one, tracked and replaced.":
    "يُصلَح الفشل حيث ينشأ. والحل المؤقت يُسمّى كذلك، ويُتابَع ويُستبدَل.",
  "Links":
    "روابط",
  "The layers of gala, from programs down to the machine":
    "طبقات gala، من البرامج نزولًا إلى الآلة",
  "Programs, unchanged":
    "برامج، دون تعديل",
  "Windows programs":
    "برامج Windows",
  "Libraries in user mode":
    "مكتبات في وضع المستخدم",
  "gala's clean-room DLLs":
    "مكتبات DLL من gala مكتوبة بأسلوب الغرفة النظيفة",
  "The distribution's own":
    "مكتبات التوزيعة نفسها",
  "The ABI boundary: system calls":
    "حدّ ABI: استدعاءات النظام",
  "the only place where gala imitates anything":
    "المكان الوحيد الذي يحاكي فيه gala أي شيء",
  "Personalities":
    "الشخصيات",
  "NT layer":
    "طبقة NT",
  "handles · processes · registry · security · sockets":
    "المقابض · العمليات · السجل · الأمان · المقابس",
  "Linux layer":
    "طبقة Linux",
  "system calls · signals · epoll · Wayland server":
    "استدعاءات النظام · الإشارات · epoll · خادم Wayland",
  "Shared services":
    "خدمات مشتركة",
  "windows on the screen":
    "النوافذ على الشاشة",
  "Files":
    "الملفات",
  "C: and the disk log":
    "C: وسجل أحداث القرص",
  "Network":
    "الشبكة",
  "Sessions":
    "الجلسات",
  "users and desktops":
    "المستخدمون وأسطح المكتب",
  "The core":
    "اللبّ",
  "Memory · threads and scheduler · one clock · drivers · handover":
    "الذاكرة · الخيوط والمُجدول · ساعة واحدة · المُشغّلات · التسليم",
  "The architecture seam":
    "فاصل المعمارية",
  "works":
    "يعمل",
  "in progress":
    "قيد العمل",
  "The machine":
    "الآلة",
  "A PC or a virtual machine: UEFI or BIOS · virtio, NVMe or AHCI disk · virtio or USB Ethernet network · virtio display · PS/2 or USB input":
    "حاسوب شخصي أو آلة افتراضية: UEFI أو BIOS · قرص virtio أو NVMe أو AHCI · شبكة virtio أو إيثرنت USB · عرض virtio · إدخال PS/2 أو USB",
  "Windows programs are on the left and Linux programs on the right. Both go down to the same core. Everything below the boundary is gala's own design.":
    "برامج Windows على اليمين وبرامج Linux على اليسار. كلاهما ينزل إلى اللبّ نفسه. وكل ما تحت الحد من تصميم gala الخاص.",
  "user mode":
    "وضع المستخدم",
  "kernel":
    "النواة",
  "How Windows and Linux programs get a window on the same desktop":
    "كيف تحصل برامج Windows وLinux على نافذة في سطح المكتب نفسه",
  "system calls":
    "استدعاءات النظام",
  "a Unix socket to gala's Wayland server":
    "مقبس Unix إلى خادم Wayland في gala",
  "xterm and other X11 programs":
    "xterm وبرامج X11 الأخرى",
  "the same Wayland server":
    "خادم Wayland نفسه",
  "shasha: one window list, one taskbar, one focus":
    "shasha: قائمة نوافذ واحدة، وشريط مهام واحد، وتركيز واحد",
  "framebuffer or virtio-gpu":
    "framebuffer أو virtio-gpu",
  "Three routes lead to the same window list. The taskbar, the task manager and UI Automation treat every window alike, whichever system it came from.":
    "ثلاثة مسارات تؤدي إلى قائمة النوافذ نفسها. يعامل شريط المهام ومدير المهام وUI Automation كل نافذة بالطريقة نفسها، أيًّا كان النظام الذي جاءت منه.",
  "Works":
    "يعمل",
  "running kernel":
    "النواة العاملة",
  "new kernel":
    "النواة الجديدة",
  "this machine":
    "هذه الآلة",
  "another machine":
    "آلة أخرى",
  "done":
    "مكتمل",
  "planned":
    "مُخطّط",
  "The test-first loop":
    "حلقة الاختبار أولًا",
  "Write a test program":
    "اكتب برنامج اختبار",
  "a small Windows .exe in user/<feature>_test":
    "ملف .exe صغير لـ Windows في user/<feature>_test",
  "Run it on Windows 11":
    "شغّله على Windows 11",
  "its output is the expected result":
    "خرجه هو النتيجة المتوقعة",
  "Run it on gala":
    "شغّله على gala",
  "in gala-um (seconds) and booted in QEMU":
    "في gala-um (ثوانٍ) وبإقلاع في QEMU",
  "See it fail, then implement":
    "شاهده يفشل، ثم نفّذ",
  "until gala's output equals Windows'":
    "حتى يطابق خرج gala خرج Windows",
  "Check it in":
    "أودِعه",
  "the scenario joins the suite CI runs on every change":
    "ينضم السيناريو إلى المجموعة التي يشغّلها CI مع كل تغيير",
  "the same binary runs on both systems, and the two outputs are compared":
    "الملف التنفيذي نفسه يعمل على النظامين، ويُقارَن الخرجان",
  "The x86_64 image boots a PC directly, by BIOS or UEFI. Written to a USB stick, it runs entirely from memory and leaves the computer's own disks as they were, unless you install gala onto one from its start menu.":
    "تُقلع صورة x86_64 حاسوبًا شخصيًا مباشرة، عبر BIOS أو UEFI. وعند كتابتها على ذاكرة USB تعمل بالكامل من الذاكرة وتترك أقراص الحاسوب نفسه كما كانت، ما لم تثبّت gala على أحدها من قائمة ابدأ فيها.",
  "A USB stick of 1 GB or more whose contents you can lose: writing the image erases it.":
    "ذاكرة USB بسعة 1 غيغابايت أو أكثر يمكنك الاستغناء عن محتواها: كتابة الصورة تمحوها.",
  "A 64-bit Intel or AMD PC with 256 MB of memory or more (Intel from 2012 or AMD from 2015 onwards, for its random-number instruction). From the stick the whole image is loaded into memory; installed on a disk, gala reads its files from there as they are used, and its desktop and programs run in 160 MB.":
    "حاسوب Intel أو AMD بمعمارية 64 بت وذاكرة 256 ميغابايت أو أكثر (Intel من 2012 أو AMD من 2015 فصاعدًا، لأجل تعليمة الأرقام العشوائية فيه). عند التشغيل من ذاكرة USB تُحمَّل الصورة كلها في الذاكرة؛ أما بعد تثبيته على قرص فيقرأ gala ملفاته منه عند استخدامها، ويعمل سطح المكتب والبرامج في 160 ميغابايت.",
  "gala-x86_64.iso from the download above, its SHA-256 checked.":
    "الملف gala-x86_64.iso من التنزيل أعلاه، بعد التحقق من SHA-256 الخاص به.",
  "Write the image to the stick":
    "اكتب الصورة على ذاكرة USB",
  "The image is written byte for byte to the whole stick, not copied onto it as a file. Check the stick's name twice: the wrong one erases another disk.":
    "تُكتب الصورة بايتًا ببايت على الذاكرة بأكملها، ولا تُنسخ إليها كملف. تحقّق من اسم الذاكرة مرتين: اختيار الخاطئ يمحو قرصًا آخر.",
  "With Rufus: choose the stick under Device, choose the image with SELECT, then START. When Rufus asks how to write it, choose DD Image mode. balenaEtcher works too: Flash from file, Select target, Flash.":
    "باستخدام Rufus: اختر الذاكرة تحت Device، واختر الصورة عبر SELECT، ثم START. وحين يسألك Rufus عن طريقة الكتابة، اختر وضع DD Image. ويعمل balenaEtcher أيضًا: Flash from file، ثم Select target، ثم Flash.",
  "Find the stick in the list (say /dev/disk4), unmount it, write the image to its raw device (rdisk), then eject it. Or use balenaEtcher.":
    "اعثر على الذاكرة في القائمة (لنقل /dev/disk4)، وألغِ تركيبها، واكتب الصورة على جهازها الخام (rdisk)، ثم أخرجها. أو استخدم balenaEtcher.",
  "Find the stick in the list (say /dev/sdb: the whole device, not a partition such as /dev/sdb1), then write the image to it.":
    "اعثر على الذاكرة في القائمة (لنقل /dev/sdb: الجهاز بأكمله، لا قسمًا مثل /dev/sdb1)، ثم اكتب الصورة عليها.",
  "Turn Secure Boot off":
    "أوقف Secure Boot",
  "On a UEFI PC, open the firmware's settings (a key at power-on, often F2, Del or F10), find Secure Boot under Security or Boot and disable it: the bootloader on the image is not signed yet. If Windows on that PC uses BitLocker, have its recovery key at hand, as changing Secure Boot can make Windows ask for it. Turn Secure Boot back on when you are done.":
    "على حاسوب يعمل بـ UEFI، افتح إعدادات البرنامج الثابت (بمفتاح عند التشغيل، غالبًا F2 أو Del أو F10)، واعثر على Secure Boot ضمن Security أو Boot وعطّله: مُحمّل الإقلاع في الصورة غير موقّع بعد. وإن كان Windows على ذلك الحاسوب يستخدم BitLocker، فاجعل مفتاح الاسترداد في متناولك، إذ قد يجعل تغيير Secure Boot نظام Windows يطلبه. أعِد تفعيل Secure Boot حين تنتهي.",
  "Start the PC from the stick":
    "شغّل الحاسوب من ذاكرة USB",
  "Plug the stick in, power the PC on and press its boot menu key (often F12, F11, F10, F9 or Esc), then choose the USB stick; where it is listed twice, the UEFI entry. On an Intel Mac, hold the Option key at power-on. Macs with Apple silicon cannot start it.":
    "صِل الذاكرة، وشغّل الحاسوب واضغط مفتاح قائمة الإقلاع (غالبًا F12 أو F11 أو F10 أو F9 أو Esc)، ثم اختر ذاكرة USB؛ وإن ظهرت مرتين، فاختر مُدخل UEFI. على حاسوب Mac بمعالج Intel، اضغط مطولًا على مفتاح Option عند التشغيل. أما أجهزة Mac بمعالجات Apple silicon فلا يمكنها تشغيلها.",
  "gala's boot screen, then its log scrolling as it starts, and then its desktop with the taskbar and the start menu. To leave, press the power button: gala shuts down, as Windows does (if the PC stays on, hold the button until it turns off). Then take the stick out: the PC starts its usual system.":
    "شاشة إقلاع gala، ثم سجل أحداثها يتمرّر أثناء بدء التشغيل، ثم سطح مكتبها مع شريط المهام وقائمة ابدأ. للخروج، اضغط زر التشغيل: يُطفئ gala الحاسوب كما يفعل Windows (وإن بقي الحاسوب يعمل، فاضغط الزر مطولًا حتى ينطفئ). ثم أخرج الذاكرة: يبدأ الحاسوب نظامه المعتاد.",
  "It is tested in virtual machines, booted from a USB stick under BIOS and UEFI, but not yet on physical PCs: expect some not to start it. The hardware report image below writes what gala found on yours to the stick.":
    "إنها مُختبَرة في آلات افتراضية، بإقلاع من ذاكرة USB عبر BIOS وUEFI، لكن ليس بعدُ على حواسيب فعلية: توقّع ألّا يشغّلها بعضها. وصورة تقرير العتاد أدناه تكتب على ذاكرة USB ما وجده gala في حاسوبك.",
  "about 130 MB":
    "نحو 130 ميغابايت",
  "Hardware report":
    "تقرير العتاد",
  "For a PC gala has not run on yet. Written to a USB stick and booted, it is the x86_64 image that also writes a text file about the machine onto that same stick, and nothing else: not to the PC's own disks, not to any other stick.":
    "لحاسوب لم يعمل عليه gala بعد. حين تُكتب على ذاكرة USB ويُقلع منها، فهي صورة x86_64 نفسها، تكتب أيضًا ملفًا نصيًا عن الجهاز على تلك الذاكرة نفسها، ولا شيء غيره: لا على أقراص الحاسوب، ولا على أي ذاكرة أخرى.",
  "How to use it":
    "طريقة استخدامها",
  "Tell us how your PC did":
    "أخبرنا كيف جرى الأمر على حاسوبك",
  "gala has not yet been tried on physical PCs, and a report from yours is the most useful thing you can give it. The hardware report image boots like the one above and writes what gala found on the machine into a text file on the stick it booted from, so you can read it on another computer and send it.":
    "لم يُجرَّب gala بعدُ على حواسيب فعلية، وتقرير من حاسوبك أنفع ما يمكنك تقديمه له. تُقلع صورة تقرير العتاد كالصورة أعلاه، وتكتب ما وجده gala في الجهاز في ملف نصي على ذاكرة USB التي أقلع منها، فتقرؤه على حاسوب آخر وترسله.",
  "Write it to a USB stick":
    "اكتبها على ذاكرة USB",
  "Download gala-report.iso and write it to a stick of 256 MB or more as above: it erases the stick. Put the stick in a USB port of the PC itself if you can; a blue USB 3 port is fine. gala drives hubs too, but so far only in virtual machines.":
    "نزّل gala-report.iso واكتبه على ذاكرة سعتها 256 ميغابايت أو أكثر كما في الأعلى: الكتابة تمحو الذاكرة. ضع الذاكرة في منفذ USB في الحاسوب نفسه إن استطعت؛ ومنفذ USB 3 الأزرق مناسب. يشغّل gala الموزّعات أيضًا، لكن في آلات افتراضية فقط حتى الآن.",
  "Start the PC from it":
    "شغّل الحاسوب منها",
  "With Secure Boot off, start the PC from the stick, by UEFI or by the legacy BIOS mode. The screen shows gala's log. When it says that the report is on the USB stick, the file is written (that can take a minute), and gala's desktop follows 20 seconds later. The file is written again every 30 seconds while the log grows, so you can turn the PC off at any time. If the boot stops before that line, wait a minute anyway: what was gathered so far is on the stick. If the screen says the report could not be written, take a photo of the screen instead.":
    "بعد إيقاف Secure Boot، شغّل الحاسوب من الذاكرة، عبر UEFI أو وضع BIOS القديم. تعرض الشاشة سجلّ gala. حين يقول إن التقرير على ذاكرة USB، يكون الملف قد كُتب (وقد يستغرق ذلك دقيقة)، ثم يظهر سطح مكتب gala بعد 20 ثانية. ويُكتب الملف من جديد كل 30 ثانية ما دام السجل يطول، فيمكنك إطفاء الحاسوب في أي وقت. وإن توقّف الإقلاع قبل ذلك السطر، فانتظر دقيقة على أي حال: ما جُمع حتى الآن موجود على الذاكرة. وإن قالت الشاشة إن التقرير تعذّرت كتابته، فالتقط صورة للشاشة بدلًا منه.",
  "Read the report":
    "اقرأ التقرير",
  "On another computer, open the stick's drive named GALA REPORT and its GALA-REPORT folder: report-1.txt is the first boot's, report-2.txt the next one's, and so on. Windows may also show the stick's other partitions, which hold the image, and offer to format them: choose Cancel.":
    "على حاسوب آخر، افتح محرك الذاكرة المسمّى GALA REPORT ومجلده GALA-REPORT: الملف report-1.txt للإقلاع الأول، وreport-2.txt للذي يليه، وهكذا. وقد يعرض Windows أيضًا أقسام الذاكرة الأخرى، وفيها الصورة، ويعرض تهيئتها: اختر Cancel (إلغاء).",
  "Send it":
    "أرسله",
  "Please send the report file, also when gala did not start at all: a report of what went wrong on a real machine is what gets it fixed. The button below opens a hardware report on gala's GitHub page, where you name the PC, say what you saw and attach the file. It is plain text, so you can read all of it before you send it.":
    "نرجو أن ترسل ملف التقرير، حتى إن لم يعمل gala إطلاقًا: فتقرير عمّا أخفق على جهاز حقيقي هو ما يتيح إصلاحه. يفتح الزر أدناه تقريرًا عن العتاد في صفحة gala على GitHub، تذكر فيه اسم الحاسوب وما رأيته وترفق الملف. وهو نص عادي، فيمكنك قراءته كله قبل إرساله.",
  "Send a hardware report on GitHub":
    "أرسل تقريرًا عن العتاد على GitHub",
  "What the file holds: the processor, the firmware and the PC's maker, model and BIOS version, the memory, the ACPI tables, every PCI device with the driver gala has for it (or none), the USB devices, the disks, the screen, the keyboard and mouse, and gala's log of the boot. Serial numbers and network (MAC) addresses are left out.":
    "ما يحويه الملف: المعالج، والبرنامج الثابت مع الشركة المصنّعة للحاسوب وطرازه وإصدار BIOS، والذاكرة، وجداول ACPI، وكل جهاز PCI مع المُشغّل الذي لدى gala له (أو لا شيء)، وأجهزة USB، والأقراص، والشاشة، ولوحة المفاتيح والفأرة، وسجلّ gala للإقلاع. وتُستبعد الأرقام التسلسلية وعناوين الشبكة (MAC).",
  "The keyboard and mouse work as PS/2 devices, or as USB ones, plugged in before gala starts or while it runs, on the PC's own ports or behind USB hubs (gala's own USB driver reads them, tested in virtual machines).":
    "تعمل لوحة المفاتيح والفأرة كأجهزة PS/2، أو كأجهزة USB موصولة قبل بدء gala أو أثناء عملها، في منافذ الحاسوب نفسه أو خلف موزّعات USB (يقرؤها مُشغّل USB الخاص بـ gala، وقد اختُبر في آلات افتراضية).",
  "The network is a USB Ethernet adapter of the standard CDC-ECM or NCM kind, its address asked for by DHCP: tested in virtual machines, not yet on a physical PC. A PC's built-in network card, its Wi-Fi card and its sound chip have no driver yet: Wi-Fi and sound are built and tested in virtual machines only. USB serial adapters (CDC-ACM and FTDI) and USB touch screens are driven, also tested in virtual machines only.":
    "الشبكة محوّل إيثرنت USB من النوع القياسي CDC-ECM أو NCM، يُطلب عنوانه عبر DHCP: مُختبَر في آلات افتراضية، لا على حاسوب فعلي بعد. ولا مُشغّل بعدُ لبطاقة الشبكة المدمجة في الحاسوب ولا لبطاقة Wi-Fi فيه ولا لشريحة الصوت: فـ Wi-Fi والصوت مبنيّان ومُختبَران في آلات افتراضية فقط. أما محوّلات USB التسلسلية (CDC-ACM وFTDI) وشاشات اللمس عبر USB فلها مُشغّلات، مُختبَرة كذلك في آلات افتراضية فقط.",
  "Its start menu's “Install gala” (through UAC) puts gala onto a whole disk, erasing it, and on a UEFI or BIOS PC that disk then starts gala by itself. This is tested in virtual machines only: gala's NVMe and AHCI drivers, one of which a PC's disk needs, have not yet run on a physical one. gala drives every disk it finds (each NVMe namespace and each AHCI port, completions by interrupt, several requests at once), and does not install beside another system yet.":
    "يضع «Install gala» في قائمة ابدأ (عبر UAC) نظام gala على قرص كامل بعد محوه، ثم يُقلع ذلك القرص gala بنفسه على حاسوب يعمل بـ UEFI أو BIOS. وهذا مُختبَر في آلات افتراضية فقط: فمُشغّلا NVMe وAHCI لدى gala، وقرص الحاسوب يحتاج أحدهما، لم يعملا بعدُ على حاسوب فعلي. وتتعامل gala مع كل قرص تجده (كل مساحة أسماء NVMe وكل منفذ AHCI، وتُعلَم بانتهاء الطلبات عبر المقاطعات، مع عدة طلبات في آن واحد)، ولا تُثبَّت بجوار نظام آخر بعد.",
  "Run it from a USB stick":
    "شغّله من ذاكرة USB",
  "You need":
    "ما تحتاج إليه",
  "Limits for now":
    "القيود حاليًا",
  "API coverage":
    "تغطية الواجهات البرمجية",
  "Roadmap":
    "خارطة الطريق",
  "How much of Windows' API gala's own DLLs provide, measured two ways: against all of Windows, and against what real programs import.":
    "كم توفّر مكتبات DLL الخاصة بـ gala من الواجهات البرمجية لـ Windows، مقيسًا بطريقتين: مقابل Windows كله، ومقابل ما تستورده برامج حقيقية.",
  "Every item of gala's roadmap and where it stands, read from the roadmap itself when this page is built.":
    "كل بند في خارطة طريق gala وأين وصل، مقروءًا من خارطة الطريق نفسها عند بناء هذه الصفحة.",
  "What programs import":
    "ما تستورده البرامج",
  "The Windows functions each program imports, from its executables and the DLLs of its own they load, and how many of those gala's DLLs export. The bar counts all of them; the figure after it, only the static imports, which Windows resolves before the program runs (the rest are delay imports, each resolved the first time it is called).":
    "دوال Windows التي يستوردها كل برنامج، من ملفاته التنفيذية ومن مكتبات DLL الخاصة به التي تحمّلها، وكم منها تصدّره مكتبات gala. يعدّها الشريط كلها؛ والرقم بعده لا يعدّ إلا الاستيراد الثابت، الذي يحلّه Windows قبل أن يعمل البرنامج (والباقي استيراد مؤجَّل، تُحلّ كل دالة منه أول مرة تُستدعى).",
  "Windows' DLLs, one by one":
    "مكتبات DLL في Windows، واحدة واحدة",
  "The largest of the Windows DLLs gala has its own of, each against every function the Windows one exports. A DLL gala does not have counts as none of its functions in the whole above.":
    "أكبر مكتبات DLL في Windows التي لدى gala نسختها الخاصة منها، كلٌّ مقابل كل دالة تصدّرها نظيرتها في Windows. أما المكتبة التي ليست لدى gala فلا تُحسب أيٌّ من دوالها في الكلّ أعلاه.",
  "exported for real":
    "مُصدَّرة بتنفيذ فعلي",
  "a stub that reports failure":
    "بديل يُبلغ عن الفشل",
  "What these figures do not see":
    "ما لا تراه هذه الأرقام",
  "Functions a program looks up while it runs (GetProcAddress) are in no import table, and neither are the methods of COM interfaces: a program can import everything it names and still stop on one of those.":
    "الدوال التي يبحث عنها البرنامج أثناء تشغيله (GetProcAddress) ليست في أي جدول استيراد، ولا كذلك توابع واجهات COM: قد يجد البرنامج كل ما يستورده بالاسم ثم يتوقف عند إحداها.",
  "An export that exists may do only part of its job. These figures say what a program finds when it loads, not that it works: the boot scenarios in What runs say that.":
    "قد لا تؤدي الدالة المُصدَّرة إلا جزءًا من عملها. تقول هذه الأرقام ما يجده البرنامج عند تحميله، لا أنه يعمل: سيناريوهات الإقلاع في «ما الذي يعمل» هي التي تقول ذلك.",
  "They are read from the files' import and export tables, metadata every Windows binary carries, never from Microsoft's code.":
    "تُقرأ من جداول الاستيراد والتصدير في الملفات، وهي بيانات وصفية يحملها كل ملف ثنائي في Windows، ولا تُقرأ أبدًا من شيفرة Microsoft.",
  "Microsoft Office (Word, Excel, PowerPoint)":
    "Microsoft Office (Word وExcel وPowerPoint)",
  "Done":
    "منجَز",
  "Later":
    "لاحقًا",
  "Parked":
    "مؤجَّل",
  "Foundation and the NT layer":
    "الأساس وطبقة NT",
  "Boot, memory, scheduler, user mode":
    "الإقلاع والذاكرة والمجدول ونمط المستخدم",
  "NT core services":
    "خدمات NT الأساسية",
  "XSAVE and AVX state":
    "حالة XSAVE وAVX",
  "Screen console, cargo xtask screenshot":
    "طرفية الشاشة، cargo xtask screenshot",
  "SMP bring-up":
    "تشغيل المعالجات المتعددة (SMP)",
  "SMP scheduling":
    "الجدولة على المعالجات المتعددة",
  "SMP memory: user TLB shootdown":
    "ذاكرة SMP: إبطال TLB لنمط المستخدم",
  "SMP robustness and early-boot telemetry":
    "متانة SMP وقياسات بداية الإقلاع",
  "Clock calibration under host load":
    "معايرة الساعة تحت حمل المضيف",
  "SMP, the rest":
    "SMP، البقية",
  "Test speed":
    "سرعة الاختبارات",
  "Boot-test limits on the VM's run time":
    "حدود boot-test على زمن تشغيل الآلة الافتراضية",
  "Ledger, event stream, backtraces, benchmarks":
    "السجل وتدفق الأحداث وتتبّع المكدس وقياسات الأداء",
  "Window pictures without a screen":
    "صور النوافذ دون شاشة",
  "A hung run's own logs":
    "سجلات التشغيل المعلّق نفسه",
  "gala-um":
    "gala-um",
  "gala-um: more than one NT process":
    "gala-um: أكثر من عملية NT واحدة",
  "gala-um: a window on the host":
    "gala-um: نافذة على المضيف",
  "Windows applications in CI through gala-um":
    "تطبيقات Windows في CI عبر gala-um",
  "Lints before every commit":
    "فحوص الشيفرة قبل كل إيداع",
  "Portability seams for a second architecture":
    "مفاصل النقل إلى معمارية ثانية",
  "Hygiene sweeps":
    "حملات تنظيف الشيفرة",
  "Programs and Win32":
    "البرامج وWin32",
  "kernel32, first part":
    "kernel32، الجزء الأول",
  "Go hello world":
    "«Hello world» بلغة Go",
  "Workable Go programs":
    "برامج Go قابلة للاستخدام",
  "Networking: virtio-net, TCP/IP, AFD, ws2_32, UDP":
    "الشبكات: virtio-net وTCP/IP وAFD وws2_32 وUDP",
  "Nginx (x64 build, master/worker, zlib, PCRE2, OpenSSL)":
    "Nginx (بناء x64، رئيسي/عامل، zlib وPCRE2 وOpenSSL)",
  "IPv6 sockets: loopback ::1, IPV6_V6ONLY and dual stack, the card's addresses":
    "مقابس IPv6: الاسترجاع ::1 وIPV6_V6ONLY والمكدس المزدوج وعناوين البطاقة",
  "Toward self-hosting: pipes, busybox, scripts, TinyCC (and itself), make, Lua, build speed, SQLite, file locks":
    "نحو الاستضافة الذاتية: الأنابيب وbusybox والنصوص البرمجية وTinyCC (ونفسه) وmake وLua وسرعة البناء وSQLite وأقفال الملفات",
  "busybox httpd and wget over loopback":
    "busybox httpd وwget عبر الاسترجاع المحلي",
  "32-bit x86 programs (WOW64)":
    "برامج x86 ذات 32 بت (WOW64)",
  "Unmodified prebuilt programs":
    "برامج مبنية مسبقًا دون تعديل",
  "Security model: tokens, descriptors, access checks, logons, integrity, UIPI":
    "نموذج الأمان: الرموز والواصفات وفحوص الوصول وتسجيلات الدخول والسلامة وUIPI",
  "User Account Control: the consent prompt":
    "التحكم في حساب المستخدم: نافذة الموافقة",
  "Disk: virtio-blk, a C: kept on disk, written back lazily":
    "القرص: virtio-blk، ومحرك C: محفوظ على القرص، يُكتب إليه بتأخير",
  "Schannel and the HTTP stacks on it":
    "Schannel ومكدسات HTTP المبنية عليه",
  "API gaps in the shell and runtime DLLs":
    "ثغرات الواجهات في مكتبات الصدفة ووقت التشغيل",
  "Windows divergences: the test programs on real Windows":
    "اختلافات Windows: برامج الاختبار على Windows حقيقي",
  "Linux personality":
    "شخصية Linux",
  "Linux containers: Podman and Docker on Linux, reached from Windows":
    "حاويات Linux: Podman وDocker على Linux، يُوصل إليها من Windows",
  "Desktop Linux applications":
    "تطبيقات Linux المكتبية",
  "ARM64 port":
    "النقل إلى ARM64",
  "Virtual machines on gala":
    "آلات افتراضية على gala",
  "64-bit Windows programs on ARM64":
    "برامج Windows ذات 64 بت على ARM64",
  "Beside Windows":
    "بجوار Windows",
  "Android applications":
    "تطبيقات Android",
  "Desktop, sessions and remote access":
    "سطح المكتب والجلسات والوصول عن بُعد",
  "Windows on the screen":
    "النوافذ على الشاشة",
  "Styled desktop and input":
    "سطح مكتب منسَّق والإدخال",
  "FileZilla":
    "FileZilla",
  "The Windows look":
    "مظهر Windows",
  "The shell in user mode":
    "الصدفة في نمط المستخدم",
  "Start menu: default apps and install-on-click":
    "قائمة ابدأ: التطبيقات الافتراضية والتثبيت بنقرة",
  "An AI-enabled start menu":
    "قائمة ابدأ مزوّدة بالذكاء الاصطناعي",
  "The system's actions as tools for AI clients":
    "أفعال النظام أدواتٍ لعملاء الذكاء الاصطناعي",
  "UI Automation and windows across processes":
    "UI Automation والنوافذ عبر العمليات",
  "Server and desktop workloads kept apart":
    "فصل أحمال الخادم عن أحمال سطح المكتب",
  "SSH as a remote shell":
    "SSH صدفةً عن بُعد",
  "An interactive console prompt":
    "موجّه طرفية تفاعلي",
  "Remote access and sessions":
    "الوصول عن بُعد والجلسات",
  "Graphics and GPU":
    "الرسوميات ومعالج الرسوميات",
  "Sound":
    "الصوت",
  "USB: xHCI, keyboards, mice and storage":
    "USB: xHCI ولوحات المفاتيح والفئران والتخزين",
  "The installer: gala onto a machine's disk":
    "المثبّت: gala على قرص الجهاز",
  "A real laptop: gala on hardware, waiting for updates":
    "حاسوب محمول حقيقي: gala على العتاد، بانتظار التحديثات",
  "Attaching a running process to a console window":
    "ربط عملية قيد التشغيل بنافذة طرفية",
  "gala micro":
    "gala micro",
  "gala micro: a computer on a $7 chip":
    "gala micro: حاسوب على شريحة بسبعة دولارات",
  "The Raspberry Pi Pico 2 W is a microcontroller board of about $7, with 520 KB of RAM and 4 MB of flash. gala micro runs unmodified Windows and Linux programs on it, one at a time: an editor of each, and a Windows game with its window and menus. It runs on a real board and in an emulator of the chip; the times on this page are the emulator's.":
    "لوحة Raspberry Pi Pico 2 W متحكّم دقيق بنحو سبعة دولارات، فيه 520 كيلوبايت من الذاكرة و4 ميغابايت من ذاكرة الفلاش. يشغّل gala micro عليه برامج Windows وLinux دون أي تعديل، واحدًا في كل مرة: محررًا من كل منهما، ولعبة Windows بنافذتها وقوائمها. يعمل على لوحة حقيقية وفي محاكٍ للشريحة؛ والأزمنة في هذه الصفحة أزمنة المحاكي.",
  "Microsoft Edit":
    "Microsoft Edit",
  "vi":
    "vi",
  "Mines":
    "Mines",
  "Microsoft's own edit.exe for 64-bit Windows, unmodified, here with 132 KB of RAM in use.":
    "برنامج edit.exe من Microsoft نفسها لنظام Windows بمعمارية 64 بت، دون أي تعديل، ويستخدم هنا 132 كيلوبايت من الذاكرة.",
  "BusyBox's vi for 64-bit Linux, on the file Edit just saved, here with 40 KB of RAM in use.":
    "برنامج vi من BusyBox لنظام Linux بمعمارية 64 بت، على الملف الذي حفظه Edit للتو، ويستخدم هنا 40 كيلوبايت من الذاكرة.",
  "PC programs on an Arm chip":
    "برامج الحاسوب الشخصي على شريحة Arm",
  "The chip cannot run a PC's code, so gala micro translates it to the chip's own as it runs, into RAM no program is using, and answers the system calls of both Windows and Linux.":
    "لا تستطيع الشريحة تشغيل شيفرة الحاسوب الشخصي، لذا يترجمها gala micro أثناء التشغيل إلى شيفرة الشريحة نفسها، ويضعها في ذاكرة لا يستخدمها أي برنامج، ويجيب استدعاءات النظام في Windows وLinux معًا.",
  "Programs stay in flash":
    "البرامج تبقى في الفلاش",
  "A program's pages are read where they lie in flash. Only a page the program writes to takes RAM, 4 KB at a time.":
    "تُقرأ صفحات البرنامج من مكانها في الفلاش. ولا تشغل الذاكرةَ إلا الصفحة التي يكتب فيها البرنامج، 4 كيلوبايت في كل مرة.",
  "The free RAM is always on screen":
    "الذاكرة الحرة ظاهرة دائمًا على الشاشة",
  "The last row of the screen shows how much of the 520 KB is free and what the program uses, as it runs. With a monitor and a keyboard, programs can have 416 KB.":
    "يعرض السطر الأخير من الشاشة كم بقي حرًا من الـ520 كيلوبايت وكم يستخدم البرنامج أثناء عمله. ومع شاشة ولوحة مفاتيح، يتاح للبرامج 416 كيلوبايت.",
  "Windows and Linux programs":
    "برامج Windows وLinux",
  "in an emulator of the chip":
    "في محاكٍ للشريحة",
  "A monitor":
    "شاشة",
  "80 by 25 characters over HDMI, in the emulator":
    "80 حرفًا في 25 سطرًا عبر HDMI، في المحاكي",
  "A Bluetooth keyboard":
    "لوحة مفاتيح Bluetooth",
  "pairs and types into Edit and vi, in the emulator":
    "تقترن وتكتب في Edit وvi، في المحاكي",
  "A real Pico 2 W":
    "لوحة Pico 2 W حقيقية",
  "In your browser":
    "في متصفحك",
  "the same demonstration, typed by you":
    "العرض نفسه، وأنت من يكتب",
  "Where it stands":
    "أين وصل",
  "What it needs":
    "ما يحتاج إليه",
  "A Raspberry Pi Pico 2 W, powered over USB.":
    "لوحة Raspberry Pi Pico 2 W، تتغذى عبر USB.",
  "For a monitor, a DVI adapter (such as Adafruit's DVI Sock for the Pico), soldered on, and an HDMI cable.":
    "وللشاشة، محوّل DVI (مثل DVI Sock من Adafruit للوحة Pico) يُلحم باللوحة، وكابل HDMI.",
  "A Bluetooth Low Energy keyboard with a US layout. Without one, a script types the demonstration.":
    "لوحة مفاتيح Bluetooth Low Energy بتخطيط أمريكي. ومن دونها يكتب نصٌّ برمجي العرض التوضيحي.",
  "It runs on a real Pico 2 W, but the times here are still the emulator's.":
    "يعمل على لوحة Pico 2 W حقيقية، لكن الأزمنة هنا ما زالت أزمنة المحاكي.",
  "its times not measured yet":
    "لم تُقَس أزمنتها بعد",
  "It runs one program at a time, with one window at most; there is no desktop.":
    "يشغّل برنامجًا واحدًا في كل مرة، بنافذة واحدة على الأكثر؛ ولا سطح مكتب فيه.",
  "Edit takes about a tenth of a second to show what is typed, in the emulator.":
    "يحتاج Edit إلى نحو عُشر ثانية ليُظهر ما يُكتب، في المحاكي.",
  "The keyboard has to be paired again after the power was off.":
    "يجب إقران لوحة المفاتيح من جديد بعد انقطاع الطاقة.",
  "The Windows build of Simon Tatham's Mines, unmodified, with 188 KB of RAM in use, its picture included.":
    "نسخة Windows من لعبة Mines لـSimon Tatham، دون أي تعديل، وتستخدم هنا 188 كيلوبايت من الذاكرة، بما فيها صورتها.",
  "No frame buffer":
    "من دون مخزن مؤقت للإطار",
  "A picture of 640 by 480 pixels in 16 colours takes 150 KB. gala micro keeps only the parts that are not a plain colour or a letter, and puts each line together while the monitor shows it. Mines' whole picture takes 24 KB.":
    "صورة من 640 في 480 بكسلًا بستة عشر لونًا تشغل 150 كيلوبايت. لا يحفظ gala micro إلا الأجزاء التي ليست لونًا واحدًا ولا حرفًا، ويركّب كل سطر بينما تعرضه الشاشة. وصورة Mines كلها تشغل 24 كيلوبايت.",
  "Programs with windows":
    "برامج ذات نوافذ",
  "one window, always maximized, with a title bar, menus and dialogs: Mines, in the emulator":
    "نافذة واحدة، مكبّرة دائمًا، بشريط عنوان وقوائم ومربعات حوار: Mines، في المحاكي",
  "Mines takes 4 seconds to start, and 13 with its largest board, 30 by 16, in the emulator.":
    "يستغرق بدء Mines أربع ثوانٍ، و13 ثانية بلوحتها الأكبر، 30 في 16، في المحاكي.",
  "A move in Mines takes up to a third of a second, in the emulator, and up to two seconds on its largest board.":
    "تستغرق النقلة في Mines ما يصل إلى ثلث ثانية في المحاكي، وما يصل إلى ثانيتين على لوحتها الأكبر.",
  "The board has no mouse yet: a Bluetooth keyboard or the script plays.":
    "لا فأرة بعد: تلعب لوحة مفاتيح Bluetooth أو النص البرمجي.",
  "There is no image to download yet.":
    "لا توجد صورة للتنزيل بعد.",
  "gala micro: Windows and Linux programs on a Raspberry Pi Pico 2 W":
    "gala micro: برامج Windows وLinux على Raspberry Pi Pico 2 W",
  "A robot on gala: the hotel ombudsman":
    "روبوت يعمل على gala: أمين المظالم في الفندق",
  "Hardware and devices":
    "العتاد والأجهزة",
  "gala drives the machine with its own drivers, on x86_64 and ARM64; no Windows or Linux driver runs underneath. Each of these is tested in QEMU on every commit; physical PCs are the next step.":
    "يقود gala الجهاز بمُشغّلاته الخاصة، على x86_64 وARM64؛ ولا يعمل تحته أي مُشغّل من Windows أو Linux. كلٌّ من هذه يُختبر في QEMU مع كل إيداع؛ والحواسيب الفعلية هي الخطوة التالية.",
  "Wi-Fi":
    "Wi-Fi",
  "Windows' Wi-Fi API (wlanapi), gala wifi and the taskbar's network flyout. Scanning, association and the WPA2 and WPA3 handshakes run over real 802.11 frames against simulated access points, and a change of network can be a trial that goes back to the previous network by itself if the new one does not work. A driver for a real Wi-Fi card is next.":
    "واجهة Wi-Fi البرمجية في Windows ‏(wlanapi)، والأمر gala wifi، ولوحة الشبكة المنبثقة في شريط المهام. يجري المسح والاقتران ومصافحات WPA2 وWPA3 عبر إطارات 802.11 حقيقية مع نقاط وصول محاكاة، ويمكن أن يكون تغيير الشبكة تجربةً تعود من تلقاء نفسها إلى الشبكة السابقة إن لم تعمل الجديدة. ويأتي بعد ذلك مُشغّلٌ لبطاقة Wi-Fi حقيقية.",
  "USB":
    "USB",
  "gala's own xHCI driver, every controller of the machine, driven by its interrupts, and the devices on it, on its ports or behind USB 2.0 and USB 3 hubs: keyboards, mice, tablets and touch screens (HID), Ethernet adapters (CDC-ECM and NCM), serial adapters (CDC-ACM and FTDI) and USB sticks (Bulk-Only mass storage, which the hardware report writes to), plugged in and unplugged while gala runs. USB sticks as disks come next.":
    "مُشغّل xHCI الخاص بـ gala، لكل متحكّم في الجهاز، تقوده مقاطعاته، والأجهزة الموصولة به، في منافذه أو خلف موزّعات USB 2.0 وUSB 3: لوحات المفاتيح والفئران والألواح وشاشات اللمس (HID)، ومحوّلات الإيثرنت (CDC-ECM وNCM)، والمحوّلات التسلسلية (CDC-ACM وFTDI)، وذواكر USB (التخزين الكبير بنقل Bulk-Only، ويكتب إليها تقرير العتاد)، تُوصَل وتُفصل أثناء عمل gala. وتأتي بعدها ذواكر USB أقراصًا.",
  "Kiosk mode":
    "وضع الكشك",
  "DMA protection (IOMMU)":
    "الحماية من الوصول المباشر إلى الذاكرة (IOMMU)",
  "AMD's IOMMU (AMD-Vi), found through the firmware's tables and turned on at boot. Each virtio device (disk, network, screen, the event console) and each AHCI, NVMe and USB controller gets an address space of its own that holds only the memory its driver gave it, so the device cannot read or write anything else; devices behind a PCI bridge are recognised by the id the bridge gives their requests. An access outside it is stopped, and the IOMMU's interrupt has it logged as a fault at once. The same devices' interrupts go through a table of their own too, so a device can raise only the interrupts the kernel gave it, and any other message it sends is refused. Intel's VT-d is not supported yet.":
    "وحدة IOMMU من AMD ‏(AMD-Vi)، يجدها gala في جداول البرامج الثابتة ويشغّلها عند الإقلاع. يحصل كل جهاز virtio ‏(القرص والشبكة والشاشة ووحدة تحكم الأحداث) وكل متحكم AHCI وNVMe وUSB على فضاء عناوين خاص به لا يضم إلا الذاكرة التي أعطاه إياها مُشغّله، فلا يستطيع الجهاز قراءة غيرها ولا الكتابة فيه؛ وتُعرَف الأجهزة الواقعة خلف جسر PCI بالمعرّف الذي يعطيه الجسر لطلباتها. وأي وصول خارجها يُوقَف، وتجعله مقاطعة وحدة IOMMU يُسجَّل خطأً في الحال. وتمرّ مقاطعات هذه الأجهزة نفسها عبر جدول خاص بكلّ منها أيضًا، فلا يستطيع الجهاز أن يرفع إلا المقاطعات التي أعطته إياها النواة، وتُرفَض أي رسالة أخرى يرسلها. ولا يُدعم VT-d من Intel بعد.",
  "AMD GPUs for AI":
    "معالجات رسوميات AMD للذكاء الاصطناعي",
  "gala's own driver for AMD's RDNA 4 cards (the Radeon AI PRO R9700, 32 GB), for computing only: Mesa's RADV Vulkan driver on top, so llama.cpp generates an LLM's tokens on the card, for Windows and Linux programs alike. It is ported from the open parts of Linux's amdgpu driver and built on one card passed through to a gala virtual machine, its results compared with Linux's on the same card. Done with no card: RADV runs under the Linux personality and compiles a compute shader with ACO, first on Mesa's drm-shim and now on gala's own kernel: the kernel speaks amdgpu's interface on /dev/dri/renderD128, so Ubuntu's unmodified libdrm and RADV find a simulated RDNA 4 (gfx1201) device there, with GPU memory, address spaces, submissions (to one ring or to several at once) and sync objects (an eventfd told when one signals) checked as Linux checks them and the same output as on Linux. gala also builds RADV itself from Mesa's source, without LLVM, and its build gives the same output. Windows programs reach the same device as \\\\.\\Gpu0, amdgpu's calls with handles in place of Linux's file descriptors, for the Mesa driver gala builds for Windows; one security descriptor decides who may open the device from either side (a standard user may, a low-integrity program may not). That driver, RADV built for Windows with gala's own winsys, finds the device, creates it, compiles a compute shader and submits a dispatch there, with the same output as on Linux, and presents to a window: a Vulkan program's swapchain reaches its window through GDI, checked on the screen (black on the simulated device, which runs nothing, and in colour with lavapipe in RADV's place). The parsers of the card's discovery table and of AMD's firmware files, and the encoders of its command packets and page tables, are written and tested against the real firmware files. And the software above the driver already generates tokens: llama.cpp's Vulkan backend, with Mesa's lavapipe (Vulkan on the CPU) in the card's place, writes a small model's story word for word as on Linux, from a Linux program and from a Windows one (llama.cpp built for Windows by gala, on lavapipe for Windows): the same words; on the card RADV takes lavapipe's place and the tests stay. The kernel pieces it stands on are in place and tested without a card: PCI Express's extended configuration space, a card's 32 GB of memory mapped whole, write-combining mappings, MSI-X interrupts and AMD's IOMMU.":
    "مُشغّل gala الخاص لبطاقات RDNA 4 من AMD ‏(Radeon AI PRO R9700 بذاكرة 32 GB)، للحوسبة فقط: وفوقه مُشغّل Vulkan من Mesa ‏(RADV)، فيولّد llama.cpp رموز نموذج لغوي كبير على البطاقة، لبرامج Windows وLinux على حدّ سواء. وهو منقول عن الأجزاء المفتوحة من مُشغّل amdgpu في Linux، ويُبنى على بطاقة واحدة تُمرَّر إلى آلة gala افتراضية، وتُقارن نتائجه بنتائج Linux على البطاقة نفسها. وأُنجز بلا بطاقة: يعمل RADV ضمن شخصية Linux ويترجم مظلّل حوسبة بـ ACO، أولًا على drm-shim من Mesa والآن على نواة gala نفسها: تتكلّم النواة واجهة amdgpu على ‎/dev/dri/renderD128، فيجد libdrm وRADV من Ubuntu، دون تعديل، جهازًا محاكًى من RDNA 4 ‏(gfx1201) هناك، بذاكرة للمعالج الرسومي وفضاءات عناوين وإرسالات للأوامر (إلى حلقة واحدة أو إلى عدّة حلقات معًا) وكائنات تزامن (يُنبَّه eventfd حين تُشار إحداها) تُفحص كما يفحصها Linux، وبالناتج نفسه الذي يعطيه على Linux. ويبني gala أيضًا RADV بنفسه من مصدر Mesa، دون LLVM، فيعطي بناؤه الناتج نفسه. وتصل برامج Windows إلى الجهاز نفسه باسم ‎\\\\.\\Gpu0، باستدعاءات amdgpu نفسها مع مقابض مكان واصفات الملفات في Linux، لمُشغّل Mesa الذي يبنيه gala لـ Windows؛ ويقرّر واصف أمان واحد من يحقّ له فتح الجهاز من الجهتين (يحقّ ذلك للمستخدم العادي، ولا يحقّ لبرنامج منخفض السلامة). وهذا المُشغّل، أي RADV مبنيًّا لـ Windows مع طبقة gala الخاصة بينه وبين النظام (winsys)، يجد الجهاز وينشئه ويترجم مظلّل حوسبة ويرسل عليه أمر تنفيذ، بالناتج نفسه الذي يعطيه على Linux، ويعرض في نافذة: تصل سلسلة التبديل (swapchain) لبرنامج Vulkan إلى نافذته عبر GDI، ويُتحقّق منها على الشاشة (سوداء على الجهاز المحاكى الذي لا ينفّذ شيئًا، وملوّنة مع lavapipe مكان RADV). وكُتبت محلّلات جدول الاكتشاف في البطاقة وملفات البرامج الثابتة من AMD، ومُرمّزات حزم أوامرها وجداول صفحاتها، واختُبرت على ملفات البرامج الثابتة الحقيقية. والبرمجيات فوق المُشغّل تولّد الرموز منذ الآن: واجهة Vulkan الخلفية في llama.cpp، مع lavapipe من Mesa ‏(Vulkan على المعالج) مكان البطاقة، تكتب قصة نموذج صغير كلمةً كلمة كما على Linux، من برنامج Linux ومن برنامج Windows (‏llama.cpp مبنيًّا لـ Windows بيد gala، على lavapipe لـ Windows): الكلمات نفسها؛ وعلى البطاقة يحلّ RADV محلّ lavapipe وتبقى الاختبارات نفسها. وقطع النواة التي يقوم عليها جاهزة ومختبرة دون بطاقة: فضاء الإعدادات الموسّع في PCI Express، وذاكرة البطاقة البالغة 32 GB معيّنة كاملةً، والتعيينات بدمج الكتابة (write-combining)، ومقاطعات MSI-X، ووحدة IOMMU من AMD.",
  "An AMD compute driver: LLM tokens on Radeon AI PRO R9700 cards":
    "مُشغّل حوسبة لبطاقات AMD: رموز النماذج اللغوية الكبيرة على بطاقات Radeon AI PRO R9700",
  "gala kiosk shows one program full screen with no taskbar, holds back the system's key combinations, restarts the program when it ends and ends it when it stops responding: for kiosks, signage and robots.":
    "يعرض gala kiosk برنامجًا واحدًا بملء الشاشة دون شريط مهام، ويحجب تركيبات مفاتيح النظام، ويعيد تشغيل البرنامج عند انتهائه وينهيه عندما يتوقف عن الاستجابة: للأكشاك واللافتات الرقمية والروبوتات.",
  "Over-the-air updates":
    "التحديثات عبر الشبكة",
  "Every release is published to a signed update feed (TUF metadata, Ed25519 keys) at updates.gala-os.com. gala system update fetches a newer release and checks it against the feed's signatures, then the kernel checks it against the release key and the rollback floor, takes its new kernel by a handover with the programs running, and keeps the new floor only once the new release has checked itself. Each release carries x86_64's and aarch64's files under one number, and each machine fetches only its own, and only the files it does not hold already: its own release is never downloaded again. The images for download, on both machines, are the feed's latest release, carrying its root and address, so gala installed from one finds itself current from its first boot and finds each new release. On an installed disk, on either machine, it writes the whole new release (kernel, system DLLs, programs, boot loader) beside the old one, each file checked against the signed manifest, and after the handover switches the boot loader to it in one write that a power cut leaves either old or new, so the next start runs the new release whole. Programs already running keep the old release's DLLs until then. A machine with its desktop open takes the release by a handover by itself, its windows and Command Prompts carried; while a program holds what a handover cannot carry yet (a job object, say), the release stays staged and the installed one runs. Nothing runs the update by itself on a schedule yet.":
    "يُنشر كل إصدار في قناة تحديثات موقّعة (بيانات TUF الوصفية ومفاتيح Ed25519) على updates.gala-os.com. يجلب الأمر gala system update إصدارًا أحدث ويتحقق منه بتواقيع القناة، ثم تتحقق النواة منه بمفتاح الإصدار وبالحدّ الأدنى للتراجع، وتأخذ نواته الجديدة بتسليم والبرامج تعمل، ولا تُثبّت الحدّ الجديد إلا بعد أن يتحقق الإصدار الجديد من نفسه. ويحمل كل إصدار ملفات x86_64 وaarch64 تحت رقم واحد، وتجلب كل آلة ملفاتها وحدها، وما لا تملكه منها فقط: فلا يُنزَّل إصدارها نفسه مرة أخرى. والصور المتاحة للتنزيل، على الآلتين، هي أحدث إصدار في القناة، وتحمل جذرها وعنوانها، فيجد gala المثبّت من إحداها نفسه محدّثًا منذ إقلاعه الأول، ويجد كل إصدار جديد. وعلى قرص مثبَّت، على أيٍّ من الآلتين، يكتب الإصدار الجديد كاملًا (النواة ومكتبات DLL النظام والبرامج ومحمّل الإقلاع) بجانب القديم، ويتحقق من كل ملف بالبيان الموقّع، وبعد التسليم يحوّل محمّل الإقلاع إليه بكتابة واحدة يتركها انقطاع الكهرباء إما قديمة أو جديدة، فيعمل الإصدار الجديد كاملًا عند الإقلاع التالي. وتبقى البرامج العاملة على مكتبات الإصدار القديم حتى ذلك الحين. والجهاز الذي يعرض سطح مكتبه يأخذ الإصدار بتسليم من تلقاء نفسه، وتُنقل نوافذه وموجّهات الأوامر فيه؛ وما دام برنامج يحمل ما لا يستطيع التسليم نقله بعد (كائن مهمة مثلًا)، يبقى الإصدار مُجهَّزًا ويعمل الإصدار المثبَّت. ولا شيء يشغّل التحديث من تلقاء نفسه على جدول بعد.",
  "The desktop":
    "سطح المكتب",
  "GTK, GIMP and Inkscape, and a distribution's desktop":
    "GTK وGIMP وInkscape، وسطح مكتب توزيعة",
  "Real ARM64 hardware":
    "عتاد ARM64 حقيقي",
  "a board booted by UEFI":
    "لوحة تُقلع عبر UEFI",
  "Power (ACPI)":
    "الطاقة (ACPI)",
  "gala's own interpreter of the firmware's ACPI tables (AML), written from the specification: it routes PCI interrupts, turns the machine off and restarts it as Windows' ExitWindowsEx asks, and shuts down when the power button is pressed, as Windows does by default, on PCs and on ARM machines alike. It drives a laptop's embedded controller, which its battery, charger, lid and brightness keys sit behind; programs read the battery through GetSystemPowerStatus and set the screen's brightness through the LCD device, as on Windows, and the taskbar shows the battery's charge and time left. On PCs it sleeps when the lid closes, the sleep button is pressed or a program calls SetSuspendState, and wakes with its programs, their timers and network connections carrying on and the desktop drawn again; programs are told before and after, as Windows tells them. It wakes by the power button, the lid or a key, as the firmware says each can, and at the time a program's wake timer asks (SetWaitableTimer); it says what woke it, and tells programs a person is back at the first key or click; a wake that does not finish is told by the next boot, with how far it got. A device whose driver cannot come back keeps the machine awake, and gala says which. Sleep on ARM machines comes next.":
    "مفسّر gala الخاص لجداول ACPI في البرنامج الثابت (AML)، مكتوب من المواصفة: يوجّه مقاطعات PCI، ويُطفئ الجهاز ويعيد تشغيله كما تطلب الدالة ExitWindowsEx في Windows، ويُطفئه عند الضغط على زر التشغيل، كما يفعل Windows افتراضيًا، على الحواسيب الشخصية وأجهزة ARM على السواء. ويشغّل المتحكّم المدمج في الحاسوب المحمول، الذي تقف خلفه البطارية والشاحن والغطاء ومفاتيح السطوع؛ وتقرأ البرامج حالة البطارية عبر GetSystemPowerStatus وتضبط سطوع الشاشة عبر جهاز LCD، كما في Windows، ويعرض شريط المهام شحن البطارية والوقت المتبقي. وعلى الحواسيب الشخصية يدخل السكون عند إغلاق الغطاء أو الضغط على زر السكون أو حين يستدعي برنامج SetSuspendState، ويستيقظ وبرامجه تتابع عملها بمؤقّتاتها واتصالاتها الشبكية، ويُرسم سطح المكتب من جديد؛ وتُبلَّغ البرامج قبل السكون وبعده كما يبلّغها Windows. ويستيقظ بزر التشغيل أو بفتح الغطاء أو بمفتاح، بحسب ما يقوله البرنامج الثابت عن كلٍّ منها، وفي الموعد الذي يطلبه مؤقّت إيقاظ لبرنامج (SetWaitableTimer)؛ ويذكر ما أيقظه، ويبلّغ البرامج بعودة شخص إلى الجهاز عند أول ضغطة مفتاح أو نقرة؛ وإذا لم يكتمل استيقاظٌ ذكر الإقلاعُ التالي ذلك ومدى ما بلغه. وإذا كان لجهازٍ برنامجُ تشغيل لا يستطيع العودة من السكون بقي الجهاز مستيقظًا، ويذكر gala أيّ جهاز هو. ويأتي بعد ذلك السكون على أجهزة ARM.",
  "Serial ports":
    "المنافذ التسلسلية",
  "Windows' serial API over a PC's second 16550 UART (COM2) and over USB serial adapters, CDC-ACM and FTDI, each a COM port from COM3 that comes and goes as it is plugged in and out: the line's settings, the timeouts, the modem lines, XON/XOFF flow control, the events a program waits for and overlapped requests; SetupAPI lists the ports as Windows does. Linux programs reach the same ports as /dev/ttyS1, /dev/ttyUSB0 and /dev/ttyACM0, with termios.":
    "واجهة Windows البرمجية للمنافذ التسلسلية فوق منفذ UART الثاني من نوع 16550 في الحاسوب الشخصي (COM2) وفوق محوّلات USB التسلسلية، من نوعَي CDC-ACM وFTDI، وكلٌّ منها منفذ COM بدءًا من COM3 يظهر ويختفي عند توصيله وفصله: إعدادات الخط، والمهل الزمنية، وخطوط المودم، والتحكم في التدفق XON/XOFF، والأحداث التي ينتظرها البرنامج، والطلبات غير المتزامنة؛ وتسرد SetupAPI المنافذ كما يسردها Windows. وتصل برامج Linux إلى المنافذ نفسها باسم ‎/dev/ttyS1 و‎/dev/ttyUSB0 و‎/dev/ttyACM0، مع termios.",
  "A virtio sound card's playback and capture streams, and WASAPI on top: programs play and record through COM's MMDevice API and IAudioClient in shared mode, and the kernel mixes every program onto the card. A tone played in a test, and two programs playing at once, are checked sample for sample. winmm's waveOut and DirectSound come next.":
    "مسارات التشغيل والتسجيل في بطاقة صوت virtio، وفوقها WASAPI: تُشغّل البرامج الصوت وتسجّله عبر واجهة MMDevice في COM وIAudioClient في الوضع المشترك، وتمزج النواة صوت كل البرامج على البطاقة. ونغمةٌ تُشغَّل في اختبار، وبرنامجان يُشغّلان معًا، يُفحصان عيّنةً عيّنة. ويأتي بعدها waveOut في winmm وDirectSound.",
  "Serial ports: COM ports and USB serial adapters":
    "المنافذ التسلسلية: منافذ COM ومحوّلات USB التسلسلية",
  "Kiosk mode: one application, full screen":
    "وضع الكشك: تطبيق واحد بملء الشاشة",
  "A fleet of machines managed from afar":
    "أسطول من الأجهزة يُدار عن بُعد",
  "A smaller kernel: what moves to user mode":
    "نواة أصغر: ما ينتقل إلى وضع المستخدم",
  "Memory needed to run":
    "الذاكرة اللازمة للتشغيل",
  "Cameras":
    "الكاميرات",
  "Wi-Fi: a dynamic interface, 802.11 and the Windows APIs":
    "Wi-Fi: واجهة ديناميكية و802.11 وواجهات Windows البرمجية",
  "A web browser: stock Edge":
    "متصفح ويب: Edge كما هو",
  "Microsoft 365 apps and the new Outlook":
    "تطبيقات Microsoft 365 وOutlook الجديد",
  "Robustness, live update, tooling":
    "المتانة والتحديث الحي والأدوات",
  "Invariants":
    "الثوابت",
  "Fault injection":
    "حقن الأعطال",
  "Lock-order checking":
    "التحقق من ترتيب الأقفال",
  "Flight recorder, watchdogs, crash record across reboots":
    "مسجّل الرحلة والمراقبون وسجل الأعطال عبر إعادات التشغيل",
  "Deterministic simulation in gala-um":
    "محاكاة حتمية في gala-um",
  "Charging resources to an owner":
    "تحميل الموارد على مالكها",
  "Live mocking: clock control, record/replay, device faults":
    "المحاكاة الحية: التحكم في الساعة والتسجيل/الإعادة وأعطال الأجهزة",
  "Chain of trust for updates":
    "سلسلة الثقة للتحديثات",
  "Live update, kernel included":
    "التحديث الحي، النواة ضمنه",
  "OpenTelemetry as the telemetry model":
    "OpenTelemetry نموذجًا للقياس عن بُعد",
  "Gap reports from real runs, straight to GitHub":
    "تقارير الثغرات من تشغيلات حقيقية، مباشرة إلى GitHub",
  "Security updates: where fixes come from and how they reach machines":
    "التحديثات الأمنية: من أين تأتي الإصلاحات وكيف تصل إلى الأجهزة",
  "Crash-safe: no hard resets, a kind crash screen":
    "آمن من الأعطال: لا إعادة تشغيل قسرية، وشاشة عطل لطيفة",
  "A task manager for Windows and Linux programs alike":
    "مدير مهام لبرامج Windows وLinux على السواء",
  "A file explorer over every file system":
    "مستكشف ملفات فوق كل نظام ملفات",
  "gala install over winget manifests":
    "gala install فوق بيانات winget",
  "Snapshots: whole machines, then single programs, from the command line":
    "اللقطات: أجهزة كاملة، ثم برامج مفردة، من سطر الأوامر",
  "Windows drivers, staged and isolated":
    "مشغّلات Windows، مرحلية ومعزولة",
  "Run it in your browser":
    "شغّلها في متصفحك",
  "A third platform beside bare metal and Linux: the kernel compiled to WebAssembly, one Web Worker per processor with programs' threads taking turns on them by gala's own scheduler (JSPI; one Worker per thread where the browser lacks it), the desktop drawn on a canvas and Windows programs run by an x86-64 interpreter, their hot code translated to WebAssembly and compiled by a Worker of its own while the program goes on interpreted. Linux programs run there too, through the same interpreter: static and glibc ones, forks and threads, each test's output matching real Linux's. Programs' sockets reach each other over the tab's own loopback (127.0.0.1 and ::1), with no route off the machine; their HTTP requests go out through the browser's fetch, except those to this machine, which go to its own sockets. Nginx runs there when the visitor chooses its tile in the start menu, a package the page downloads then and checks against its list of files, and its page opens in a tab of the browser itself: the page's service worker carries the tab's requests to Nginx over gala's loopback. Its Command Prompt has BusyBox's commands (busybox-w32), ls, grep, sed, sh and the rest, piped into each other. It runs on this site; making programs fast there is under way.":
    "منصة ثالثة إلى جانب العتاد المجرّد وLinux: النواة مترجمة إلى WebAssembly، لكل معالج Web Worker تتناوب عليه خيوط البرامج وفق مجدوِل gala نفسه (عبر JSPI؛ ولكل خيط Worker خاص به حيث لا يدعمه المتصفح)، وسطح المكتب مرسوم على canvas، وبرامج Windows يشغّلها مفسّر لتعليمات x86-64 وتُترجَم شيفرتها الأكثر تنفيذًا إلى WebAssembly ويصرّفها Worker خاص بها بينما يواصل البرنامج عمله بالمفسّر. وتعمل فيها برامج Linux أيضًا عبر المفسّر نفسه: الساكنة منها والمبنية على glibc، مع fork والخيوط، ومخرجات كل اختبار مطابقة لمخرجات Linux الحقيقي. وتتصل مقابس البرامج ببعضها عبر واجهة الاسترجاع المحلية (loopback) الخاصة بالتبويب (127.0.0.1 و ::1)، بلا مسار إلى خارج الجهاز، أما طلبات HTTP فتخرج عبر fetch في المتصفح، إلا الموجّهة إلى هذا الجهاز نفسه فتذهب إلى مقابسه. ويعمل فيها Nginx حين يختار الزائر مربّعه في قائمة ابدأ، حزمةً تنزّلها الصفحة حينها وتتحقق منها مقابل قائمة ملفاتها، وتُفتح صفحته في تبويب من المتصفح نفسه: يحمل عامل الخدمة (service worker) في الصفحة طلبات التبويب إلى Nginx عبر واجهة الاسترجاع المحلية في gala. وفي موجّه الأوامر فيها أوامر BusyBox (busybox-w32)، مثل ls وgrep وsed وsh وغيرها، موصولة بعضها ببعض بالأنابيب. تعمل على هذا الموقع، والعمل جارٍ على جعل البرامج سريعة فيها.",
  "In your browser, or from bootable images of the latest build for a virtual machine or a PC. The images are early developer images: they show the kernel booting and running programs, not a desktop to use yet.":
    "في متصفحك، أو من صور قابلة للإقلاع لأحدث بناء، لآلة افتراضية أو لحاسوب شخصي. الصور نسخ مبكرة للمطوّرين: تُظهر النواة وهي تُقلع وتشغّل البرامج، لا سطح مكتب للاستخدام بعد.",
  "gala in your browser":
    "gala في متصفحك",
  "The real kernel, compiled to WebAssembly, in a browser tab: its desktop on a canvas and real Windows programs on its start menu. Nothing to install.":
    "النواة الحقيقية، مترجمة إلى WebAssembly، في لسان من ألسنة المتصفح: سطح مكتبها على canvas، وبرامج Windows حقيقية في قائمة ابدأ. لا شيء لتثبيته.",
  "Performance sweeps":
    "مسوح الأداء",
  "TCP buffers that grow: receive window auto-tuning":
    "مخازن TCP تكبر: الضبط التلقائي لنافذة الاستقبال",
  "gala on Windows: gala.exe, its own virtual machine on Windows Hypervisor Platform":
    "gala على Windows: gala.exe، آلته الافتراضية الخاصة على Windows Hypervisor Platform",
  "gala in a web browser: a WebAssembly backend":
    "gala في متصفح الويب: واجهة خلفية بـWebAssembly",
  "The gala kernel compiled to WebAssembly, running in a browser tab: its desktop on a canvas and real 64-bit Windows programs on its start menu, interpreted. Nothing to install.":
    "نواة gala مترجمة إلى WebAssembly، تعمل في لسان من ألسنة المتصفح: سطح مكتبها على canvas، وبرامج Windows حقيقية بـ64 بت في قائمة ابدأ، تعمل بالتفسير. لا شيء لتثبيته.",
  "The real gala kernel in a browser tab, compiled to WebAssembly, running real Windows programs.":
    "نواة gala الحقيقية في لسان متصفح، مترجمة إلى WebAssembly، تشغّل برامج Windows حقيقية.",
  "Installing the page's service worker, then reloading once…":
    "تثبيت عامل الخدمة (service worker) الخاص بالصفحة، ثم إعادة تحميلها مرة واحدة…",
  "Downloading: {got} of {total}":
    "التنزيل: {got} من {total}",
  "Starting the kernel…":
    "تشغيل النواة…",
  "gala stopped: {why}":
    "توقفت gala: {why}",
  "This browser cannot run gala here:":
    "لا يستطيع هذا المتصفح تشغيل gala هنا:",
  "it has no service workers on this page (a private window in Firefox turns them off, and so can a browser's settings), so the page cannot be made cross-origin isolated.":
    "لا يتيح عمّال الخدمة (service workers) في هذه الصفحة (النافذة الخاصة في Firefox تعطّلها، وكذلك قد تفعل إعدادات المتصفح)، فلا يمكن جعل الصفحة معزولة عن المصادر الأخرى (cross-origin isolated).",
  "the page was reloaded under its service worker but is still not cross-origin isolated, which this browser has not done for it.":
    "أُعيد تحميل الصفحة تحت عامل الخدمة الخاص بها، لكنها ما زالت غير معزولة عن المصادر الأخرى (cross-origin isolated)، ولم يفعل هذا المتصفح ذلك لها.",
  "it lacks {what}.":
    "ينقصه {what}.",
  "A program asked for {url}, but the browser gave this page no answer it may read: the server does not let other sites' pages read its answers (CORS), or there was no answer at all.":
    "طلب برنامج {url}، لكن المتصفح لم يعطِ هذه الصفحة جوابًا يحق لها قراءته: إما أن الخادم لا يسمح لصفحات المواقع الأخرى بقراءة أجوبته (CORS)، وإما أنه لم يكن ثمة جواب أصلًا.",
  "A program asked for {url}, but a secure page may not make plain http requests; the program would need the https address.":
    "طلب برنامج {url}، لكن الصفحة الآمنة لا يحق لها إرسال طلبات http غير المشفرة؛ يحتاج البرنامج إلى عنوان https.",
  "Send every request through a CORS proxy:":
    "مرّر كل الطلبات عبر وسيط CORS:",
  "Use":
    "استخدم",
  "Close":
    "أغلق",
  "Requests now go through {proxy}.":
    "تمر الطلبات الآن عبر {proxy}.",
  "What is gala?":
    "ما gala؟",
  "Licenses and source code":
    "التراخيص والشيفرة المصدرية",
  "Show the kernel's log":
    "أظهر سجل النواة",
  "Hide the kernel's log":
    "أخفِ سجل النواة",
  "This is the gala kernel itself, compiled to WebAssembly and running in this tab: the same NT layer, window manager and desktop that boot on a PC, drawn on a canvas. The programs on its start menu are real 64-bit Windows programs, their x86-64 code interpreted one instruction at a time and, where it runs often, translated to WebAssembly.":
    "هذه نواة gala نفسها، مترجمة إلى WebAssembly وتعمل في هذا اللسان: طبقة NT نفسها، ومدير النوافذ وسطح المكتب نفسهما اللذان يُقلعان على الحاسوب، مرسومة على canvas. والبرامج في قائمة ابدأ برامج Windows حقيقية بـ64 بت، يفسّر شيفرتها x86-64 مفسّرٌ تعليمةً تعليمةً، ويُترجَم ما يتكرر تنفيذه منها إلى WebAssembly.",
  "The kernel and the desktop run as WebAssembly, close to native speed. A Windows program's x86-64 code is translated to WebAssembly as it runs: the Command Prompt's window is up about two seconds after its tile is clicked, File Explorer's about three.":
    "تعمل النواة وسطح المكتب بـWebAssembly بسرعة قريبة من السرعة الأصلية. وتُترجَم شيفرة x86-64 لبرنامج Windows إلى WebAssembly أثناء تشغيله: تظهر نافذة موجّه الأوامر بعد نحو ثانيتين من النقر على مربّعه، ونافذة مستكشف الملفات بعد نحو ثلاث.",
  "Start gala":
    "شغّل gala",
  "gala's desktop. Click it to give it the keyboard.":
    "سطح مكتب gala. انقره لتعطيه لوحة المفاتيح.",
  "Windows key":
    "مفتاح Windows",
  "State dump to the log":
    "تفريغ الحالة إلى السجل",
  "Open gala's web server":
    "افتح خادم الويب في gala",
  "The start menu opens with the Windows key (or the button below the screen) or a click on the start button.":
    "تُفتح قائمة ابدأ بمفتاح Windows (أو بالزر تحت الشاشة) أو بنقرة على زر ابدأ.",
  "Command Prompt, the Hello window, Task Manager and File Explorer start from its tiles; Win+E opens File Explorer.":
    "موجّه الأوامر ونافذة الترحيب ومدير المهام ومستكشف الملفات تبدأ من مربعاتها، وWin+E يفتح مستكشف الملفات.",
  "The Command Prompt has BusyBox's commands (busybox-w32): ls, cat, grep, sed, vi, find, sh and the rest, typed by name, and pipelines such as echo hi | wc -c.":
    "في موجّه الأوامر أوامر BusyBox (busybox-w32): ls وcat وgrep وsed وvi وfind وsh وغيرها، تُكتب بأسمائها، والأنابيب مثل echo hi | wc -c.",
  "A web server runs inside gala when you ask for it: the start menu's \"Web server (Nginx)\" tile downloads Nginx (about 7.7 MB more, checked against the page's list of files; its bar shows how far), installs and starts it, and \"Open gala's web server\" above the desktop then opens its page in a tab of your own browser.":
    "يعمل خادم ويب داخل gala حين تطلبه: يُنزّل مربّع «خادم ويب (Nginx)» في قائمة ابدأ Nginx (نحو 7.7 ميغابايت إضافية، يُتحقق منها مقابل قائمة ملفات الصفحة، ويُظهر شريطه مقدار ما نُزّل)، ثم يثبّته ويشغّله، وبعدها يفتح «افتح خادم الويب في gala» فوق سطح المكتب صفحته في تبويب من متصفحك أنت.",
  "Everything runs in your browser: no server runs anything for the page, and gala's disk lives in the tab's memory, gone when you close it.":
    "كل شيء يعمل في متصفحك: لا خادم يشغّل شيئًا للصفحة، وقرص gala يعيش في ذاكرة اللسان ويزول حين تغلقه.",
  "A current Chrome or Edge on a computer, with a few hundred megabytes of memory to spare. Firefox and Safari are not supported for now, and phones are not expected to manage.":
    "إصدار حديث من Chrome أو Edge على حاسوب، مع بضع مئات من الميغابايتات من الذاكرة المتاحة. لا يُدعم Firefox وSafari في الوقت الحالي، ولا يُتوقع أن تتمكن الهواتف من تشغيله.",
  "The kernel's threads share one memory, which browsers allow only on a page that is cross-origin isolated. The server has to ask for that with two headers, and GitHub Pages, which serves this site, cannot send them. So the page installs a small service worker that adds them to this page's own files, and reloads once. It covers this page only, nothing else on gala-os.com.":
    "خيوط النواة تتشارك ذاكرة واحدة، ولا تسمح المتصفحات بذلك إلا في صفحة معزولة عن المصادر الأخرى (cross-origin isolated). وعلى الخادم أن يطلب ذلك بترويستين، وGitHub Pages التي تخدم هذا الموقع لا تستطيع إرسالهما. لذلك تثبّت الصفحة عامل خدمة (service worker) صغيرًا يضيفهما إلى ملفات هذه الصفحة وحدها، ثم تُعيد تحميلها مرة واحدة. ولا يشمل إلا هذه الصفحة، لا شيء غيرها على gala-os.com.",
  "In a web browser":
    "في متصفح الويب",
  // gala micro's page (Micro.tsx).
  "gala micro in your browser":
    "gala micro في متصفحك",
  "Try gala micro":
    "جرّب gala micro",
  "The kernel for the $7 chip, in a browser tab: type into Microsoft Edit and play Mines in the RAM the chip has.":
    "النواة المصنوعة للشريحة ذات الدولارات السبعة، في لسان المتصفح: اكتب في Microsoft Edit والعب Mines في حدود ذاكرة الشريحة.",
  "gala micro, the kernel that runs Windows and Linux programs on a $7 chip, compiled for the browser: use Microsoft Edit and play Mines in the 416 KB of RAM the chip has for them.":
    "gala micro، النواة التي تشغّل برامج Windows وLinux على شريحة بسبعة دولارات، مصرّفةً للمتصفح: استخدم Microsoft Edit والعب Mines في 416 كيلوبايت من الذاكرة، وهي ما تتيحه الشريحة لهما.",
  "The kernel for a $7 chip, in a browser tab: Microsoft Edit and Mines in 416 KB of RAM.":
    "نواة لشريحة بسبعة دولارات، في لسان المتصفح: Microsoft Edit وMines في 416 كيلوبايت من الذاكرة.",
  "Microsoft Edit on gala micro's monitor, with the free RAM on the last row.":
    "برنامج Microsoft Edit على شاشة gala micro، والذاكرة الحرة في السطر الأخير.",
  "This is gala micro itself, the kernel that runs unmodified Windows and Linux programs on a Raspberry Pi Pico 2 W, compiled for the browser.":
    "هذا gala micro نفسه، النواة التي تشغّل برامج Windows وLinux دون أي تعديل على Raspberry Pi Pico 2 W، مصرّفةً للمتصفح.",
  "A demonstration runs by itself until you press a key in it or click it.":
    "يعمل عرض توضيحي من تلقاء نفسه إلى أن تضغط مفتاحًا فيه أو تنقر عليه.",
  "A demonstration runs by itself until you tap it or type into it.":
    "يعمل عرض توضيحي من تلقاء نفسه إلى أن تلمسه أو تكتب فيه.",
  "gala micro's screen":
    "شاشة gala micro",
  "Start gala micro":
    "شغّل gala micro",
  "Downloads {size} when you start it.":
    "ينزّل {size} عند التشغيل.",
  "Demonstration":
    "العرض التوضيحي",
  "Restart":
    "إعادة التشغيل",
  "Click the screen to type into it. Tab goes to the program; Shift+Esc leaves the screen.":
    "انقر على الشاشة لتكتب فيها. مفتاح Tab يذهب إلى البرنامج، وShift+Esc يغادر الشاشة.",
  "What the screen shows":
    "ما تعرضه الشاشة",
  "In Edit, Ctrl+S saves, Ctrl+Q ends it, and Alt+F or the mouse opens the menus. Where the browser keeps a key for itself (Ctrl+W, Ctrl+N), use the menus.":
    "في Edit، يحفظ Ctrl+S الملف، وينهيه Ctrl+Q، ويفتح Alt+F أو الفأرة القوائم. وإذا احتفظ المتصفح بمفتاح لنفسه (Ctrl+W وCtrl+N) فاستخدم القوائم.",
  "In vi, press i to type, Esc when done, and :wq and Enter to save and end it.":
    "في vi، اضغط i لتكتب، ثم Esc عند الانتهاء، ثم ⁦:wq⁩ وEnter للحفظ والإنهاء.",
  "In Mines, click a square to open it and right-click it to put a flag. The arrow keys, Enter and Space do the same.":
    "في Mines، انقر على مربع لتفتحه، وانقر عليه بالزر الأيمن لتضع راية. وتؤدي مفاتيح الأسهم وEnter والمسافة الغرض نفسه.",
  "In Edit, tap where you want to type, or a menu: File has Save and Exit.":
    "في Edit، المس الموضع الذي تريد الكتابة فيه، أو إحدى القوائم: ففي File الحفظ (Save) والخروج (Exit).",
  "In Mines, tap a square to open it and hold it to put a flag.":
    "في Mines، المس مربعًا لتفتحه، واضغط عليه مطولًا لتضع راية.",
  "The same code as on the chip":
    "الشيفرة نفسها التي على الشريحة",
  "The kernel, the terminal, the windows and the drawing of the picture are the code that the board's image has. Only what touches the hardware is the browser's: the clock, the keyboard, the mouse and the monitor.":
    "النواة والطرفية والنوافذ ورسم الصورة هي الشيفرة التي في صورة اللوحة نفسها. ولا يتولى المتصفح إلا ما يلامس العتاد: الساعة ولوحة المفاتيح والفأرة والشاشة.",
  "Programs get the same 104 pages of RAM as on the board, 416 KB, so the last row of the screen is true for the chip as well.":
    "تحصل البرامج على الصفحات الـ104 نفسها من الذاكرة كما على اللوحة، أي 416 كيلوبايت، فالسطر الأخير من الشاشة صحيح للشريحة أيضًا.",
  "The speed is not the chip's. Here your device interprets the programs' x64 code, and most devices are faster. The board translates it to its own code, and takes about a tenth of a second to show a key in Edit and up to half a second for a move in Mines, in the emulator of the chip.":
    "أما السرعة فليست سرعة الشريحة. فهنا يفسّر جهازك شيفرة x64 التي في البرامج، ومعظم الأجهزة أسرع. أما اللوحة فتترجمها إلى شيفرتها، وتستغرق نحو عُشر ثانية لإظهار حرف في Edit وما يصل إلى نصف ثانية لنقلة في Mines، في محاكي الشريحة.",
  "Nothing you type leaves your browser. The files live in the tab's memory, and are gone when you restart or close it.":
    "لا يغادر متصفحك شيء مما تكتبه. والملفات في ذاكرة اللسان، وتزول عند إعادة التشغيل أو إغلاقه.",
  "What it runs, and the licences":
    "ما يشغّله، والرخص",
  "Microsoft Edit 2.1.0, Microsoft's own file, unmodified":
    "Microsoft Edit 2.1.0، ملف Microsoft نفسه، دون أي تعديل",
  "Mines, from Simon Tatham's Portable Puzzle Collection, unmodified":
    "Mines، من مجموعة Simon Tatham's Portable Puzzle Collection، دون أي تعديل",
  "The Spleen font":
    "خط Spleen",
  "vi is BusyBox 1.36.1":
    "برنامج vi هو BusyBox 1.36.1",
  "The musl C library, linked into BusyBox":
    "مكتبة C المسماة musl، المضمّنة في BusyBox",
  "licence":
    "الرخصة",
  "source code":
    "الشيفرة المصدرية",
  "gala is not affiliated with Microsoft.":
    "لا صلة لـgala بشركة Microsoft.",
  "Copy the log":
    "انسخ السجل",
  "Copied":
    "نُسخ",
  "Starting…":
    "جارٍ التشغيل…",
  "{program} is running.":
    "يعمل الآن: {program}.",
  "The program has ended. Choose another one, or the demonstration.":
    "انتهى البرنامج. اختر برنامجًا آخر أو العرض التوضيحي.",
  "gala micro stopped: {why} Press Restart to start it again; the log says more.":
    "توقف gala micro: {why} اضغط «إعادة التشغيل» لتشغيله من جديد؛ وفي السجل المزيد.",
  "gala micro could not start: {why}":
    "تعذّر تشغيل gala micro: {why}",
  "On-screen keyboard":
    "لوحة المفاتيح على الشاشة",
  "Show the on-screen keyboard":
    "أظهر لوحة المفاتيح على الشاشة",
  "Hide the on-screen keyboard":
    "أخفِ لوحة المفاتيح على الشاشة",
  "Full screen":
    "ملء الشاشة",
  "Leave full screen":
    "اخرج من ملء الشاشة",
  "It starts full screen where the browser allows it, and fills the window elsewhere. The button under the programs leaves it.":
    "يبدأ بملء الشاشة حيث يسمح المتصفح، ويملأ النافذة حيث لا يسمح. والزر الذي تحت البرامج يخرجك من ذلك.",
  "Escape":
    "مفتاح Escape",
  "Tab":
    "مفتاح Tab",
  "Shift":
    "مفتاح Shift",
  "Control":
    "مفتاح Control",
  "Alt":
    "مفتاح Alt",
  "Enter":
    "مفتاح Enter",
  "Backspace":
    "مسح للخلف",
  "Insert":
    "مفتاح Insert",
  "Delete":
    "حذف",
  "Home":
    "بداية السطر",
  "End":
    "نهاية السطر",
  "Page up":
    "صفحة لأعلى",
  "Page down":
    "صفحة لأسفل",
  "Left arrow":
    "سهم لليسار",
  "Right arrow":
    "سهم لليمين",
  "Up arrow":
    "سهم لأعلى",
  "Down arrow":
    "سهم لأسفل",
  "Space":
    "مسافة",
  "Letters":
    "الحروف",
  "Numbers and symbols":
    "الأرقام والرموز",
  "Function keys":
    "مفاتيح الوظائف",
  "locked":
    "مثبّت",
  "Tap the screen to click in it, and hold for a right click. Shift, Ctrl and Alt hold for the next key; press twice to lock them.":
    "المس الشاشة للنقر فيها، واضغط مطولًا للنقر بالزر الأيمن. وتبقى Shift وCtrl وAlt للمفتاح التالي؛ اضغطها مرتين لتثبيتها.",
  "Remote sessions from a browser":
    "الجلسات البعيدة من المتصفح",
  "Someone helps you from any browser, on your own screen: gala remote allow, run by an administrator in a console, shows a QR code; they open it on gala-os.com/connect, which reaches gala directly over WebRTC with no server in between, and type the six-digit code gala shows. Once you press Y and they log on with an account of this computer, they see and control your screen as it is, beside your own keyboard and mouse. While they are connected an amber banner at the top of the screen names them, and its End button ends it at once; they cannot answer a UAC prompt. One port is opened on the router (PCP or NAT-PMP) and closed again at the end. Behind a router that maps no ports, or the provider's carrier-grade NAT, gala says so: a relay for those networks is next, then a start menu tile.":
    "يساعدك شخص ما من أي متصفح، على شاشتك أنت: يعرض الأمر gala remote allow، الذي يشغّله مسؤول في نافذة الأوامر، رمز QR؛ يفتحه الشخص الآخر على gala-os.com/connect، فتصل الصفحة إلى gala مباشرة عبر WebRTC بلا خادم بينهما، ويكتب الرمز المكوّن من ستة أرقام الذي يعرضه gala. وحين تضغط Y ويسجّل الدخول بحساب على هذا الحاسوب، يرى شاشتك كما هي ويتحكّم فيها، إلى جانب لوحة مفاتيحك وفأرتك. وما دام متصلًا يظهر أعلى الشاشة شريط كهرماني باسمه، وزرّ «إنهاء» فيه ينهي الجلسة فورًا؛ ولا يستطيع الردّ على مطالبة UAC. يُفتح منفذ واحد على الموجّه (PCP أو NAT-PMP) ويُغلق في النهاية. وخلف موجّه لا يحوّل المنافذ، أو خلف ترجمة العناوين لدى مزوّد الخدمة (CGNAT)، يقول gala ذلك صراحة: والخطوة التالية مُرحِّل لهذه الشبكات، ثم مربّع في قائمة ابدأ.",
  "A relay for remote sessions":
    "مُرحِّل للجلسات البعيدة",
  "remote sessions from a browser on networks that accept no incoming connections (carrier-grade NAT, routers that map no ports), through a TURN relay; and UPnP for the routers that map ports only that way":
    "جلسات بعيدة من المتصفح على الشبكات التي لا تقبل اتصالات واردة (ترجمة العناوين لدى المزوّد، والموجّهات التي لا تحوّل المنافذ) عبر مُرحِّل TURN؛ وUPnP للموجّهات التي لا تحوّل المنافذ إلا به",
  "A remote session to gala":
    "جلسة بعيدة إلى gala",
  "Help someone on their gala computer from this browser: its owner shows a QR code, you type the code it shows, and once they allow it and you log on you see and control their screen. The browser reaches gala directly; no server sees the session.":
    "ساعد شخصًا على حاسوبه الذي يعمل بـgala من هذا المتصفح: يعرض صاحبه رمز QR، وتكتب أنت الرمز الذي يظهر على شاشته، وحين يسمح لك وتسجّل الدخول ترى شاشته وتتحكّم فيها. يصل المتصفح إلى gala مباشرة، ولا يرى الجلسةَ أيُّ خادم.",
  "This page connects your browser straight to a gala computer whose owner offered a remote session. Nothing of the session passes through gala-os.com: the link's details stay in this browser (the part after # is never sent to any server), and the connection is encrypted end to end.":
    "تصل هذه الصفحة متصفحك مباشرة بحاسوب يعمل بـgala عرض صاحبه جلسة بعيدة. لا يمرّ شيء من الجلسة عبر gala-os.com: تبقى تفاصيل الرابط في هذا المتصفح (فالجزء الذي بعد # لا يُرسل إلى أي خادم)، والاتصال مشفّر من طرف إلى طرف.",
  "Open this page from the QR code or link that gala shows. On the gala computer, its owner runs gala remote allow in a console as an administrator.":
    "افتح هذه الصفحة من رمز QR أو الرابط الذي يعرضه gala. على الحاسوب الذي يعمل بـgala يشغّل صاحبه الأمر gala remote allow في نافذة الأوامر بصلاحيات المسؤول.",
  "A current Chrome, Edge, Firefox or Safari, on a computer or a phone.":
    "إصدار حديث من Chrome أو Edge أو Firefox أو Safari، على حاسوب أو هاتف.",
  "This link is damaged ({why}). Scan the QR code again, or ask for a new link.":
    "هذا الرابط تالف ({why}). امسح رمز QR مرة أخرى، أو اطلب رابطًا جديدًا.",
  "Loading…":
    "جارٍ التحميل…",
  "Connecting to gala at {address}…":
    "جارٍ الاتصال بـgala على {address}…",
  "gala did not answer at {address}. The offer may have expired or been withdrawn (ask its owner for a new one), or a network between you blocks it.":
    "لم يُجب gala على {address}. ربما انتهت مدة العرض أو سُحب (اطلب من صاحبه عرضًا جديدًا)، أو أن شبكة بينكما تحجبه.",
  "The computer at {address} is not the one the link names: its certificate is another one. Ask the owner for a new link.":
    "الحاسوب على {address} ليس الذي يسمّيه الرابط: شهادته مختلفة. اطلب من صاحبه رابطًا جديدًا.",
  "The connection failed: {why}":
    "فشل الاتصال: {why}",
  "Connected to {name}. Its owner sees a six-digit code on gala's screen: ask them for it and type it here.":
    "تم الاتصال بـ{name}. يرى صاحبه رمزًا من ستة أرقام على شاشة gala: اطلبه منه واكتبه هنا.",
  "{left} attempts left.":
    "المحاولات المتبقية: {left}.",
  "That is not the code gala shows. {left} attempts left.":
    "ليس هذا الرمز الذي يعرضه gala. المحاولات المتبقية: {left}.",
  "Checking the code…":
    "جارٍ التحقق من الرمز…",
  "The code is right. Waiting for the owner to let you in on gala's screen…":
    "الرمز صحيح. في انتظار أن يسمح لك صاحبه بالدخول من شاشة gala…",
  "The owner let you in. Log on with an account of {name}; you will see and control the owner's screen:":
    "سمح لك صاحبه بالدخول. سجّل الدخول بحساب على {name}؛ سترى شاشة صاحبه وتتحكّم فيها:",
  "gala ended the session: {why}.":
    "أنهى gala الجلسة: {why}.",
  "Logging on…":
    "جارٍ تسجيل الدخول…",
  "The session ended: {why}":
    "انتهت الجلسة: {why}",
  "The session ended.":
    "انتهت الجلسة.",
  "Code":
    "الرمز",
  "Connect":
    "اتصال",
  "User name":
    "اسم المستخدم",
  "Password":
    "كلمة المرور",
  "Log on":
    "تسجيل الدخول",
  "Disconnect":
    "قطع الاتصال",
  "the owner did not allow the session":
    "لم يسمح صاحب الحاسوب بالجلسة",
  "too many wrong codes":
    "رموز خاطئة كثيرة",
  "nobody answered in time":
    "لم يُجب أحد في الوقت المحدد",
  "the owner withdrew the offer":
    "سحب صاحب الحاسوب العرض",
};
