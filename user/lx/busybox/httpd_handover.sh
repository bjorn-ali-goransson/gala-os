# busybox httpd across a kernel handover (ROADMAP LX "Next" 8, R9): a
# real server's listening socket carried. `busybox sh
# /lx/httpd_handover.sh` with PATH=/lx. httpd serves /lx (files that
# were there at boot: a directory written since boot would refuse the
# handover, as its cwd) on 127.0.0.1:8080; wget fetches a file before and
# after `tcpcarry_test handover` asks for the handover (on Linux it
# returns at once). One labelled line per check; the transcript is
# lx_httpd_handover.txt.
cd /lx || exit 1
busybox httpd -f -p 127.0.0.1:8080 -h /lx &
server=$!
# Ready once a request is answered (the server binds after it starts).
until busybox wget -q -O /dev/null http://127.0.0.1:8080/httpd_handover.sh 2>/dev/null; do
	busybox usleep 20000
done
echo "server answers: yes"
# To /dev/null: a file written since boot is not the next kernel's
# (without `persist`, ARCHITECTURE "Linux programs across a handover").
busybox wget -q -O /dev/null http://127.0.0.1:8080/httpd_handover.sh
echo "wget before: status $?"
./tcpcarry_test handover
echo "handover asked for: status $?"
busybox wget -q -O /lx/after.sh http://127.0.0.1:8080/httpd_handover.sh
echo "wget after: status $?"
busybox cmp /lx/httpd_handover.sh /lx/after.sh && echo "the same file: yes"
busybox wget -q -O - http://127.0.0.1:8080/missing 2>/dev/null
echo "wget missing: status $?"
busybox kill $server
# The shell's "Terminated" report goes to wait's stderr or nowhere,
# depending on whether the server was reaped before wait ran (a race on
# Linux too): discarded, so the transcript does not depend on timing.
wait $server 2>/dev/null
echo "server ended by SIGTERM: status $?"
busybox rm /lx/after.sh
echo "httpd_handover.sh: ok"
