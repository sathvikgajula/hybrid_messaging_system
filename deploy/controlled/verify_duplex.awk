# Every source must have one sender, relay and opposite receiver report.
# Times are relative to the scheduled tick. A late packet still counts.
function fail(why) {
    failed = 1
    print "invalid duplex evidence", why, source, role > "/dev/stderr"
    exit 1
}
$1 == "duplex" {
    role = $2
    if (role !~ /^(sender|relay|receiver)$/ || $3 !~ /^from=[12]$/) fail("route")
    source = substr($3,6)
    if (++seen[source,role]!=1 || $4!="packets=250" || $5 !~ /^udp_bytes=[1-9][0-9]*$/)
        fail("counts")
    bytes[source,role] = substr($5,11)+0
    if (role=="relay") {
        if (NF!=5) fail("relay")
        next
    }
    if (NF!=257 || $7!="ms") fail("trace")
    if (role=="sender") {
        if ($6 !~ /^opus_bytes=[1-9][0-9]*$/ || substr($6,12)+0>=bytes[source,role])
            fail("Opus bytes")
    } else if ($6!="first_only_rejected=125") fail("stale context")
    late = peak = 0
    for (i=8; i<=NF; ++i) {
        if ($i !~ /^[0-9]+[.][0-9]+$/ || $i+0>100000) fail("sample")
        if (i>8 && 20.0000001+$i < $(i-1)+0) fail("clock order")
        if ($i+0>20) ++late
        if ($i+0>peak) peak=$i+0
    }
    printf "duplex_timing %s from=%d late_ticks=%d rotate_ms=%.6f max_ms=%.6f\n", role,source,late,$133,peak
}
END {
    if (failed) exit 1
    for (source=1; source<=2; ++source) {
        n=bytes[source,"sender"]
        if (n<=0 || n!=bytes[source,"relay"] || n!=bytes[source,"receiver"]) fail("delivery")
    }
}
