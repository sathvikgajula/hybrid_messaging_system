# Independent check of the paced fixture. Each process emits its own ordered
# stream. Timing values may exceed the deadline, but must match the raw trace.
function fail(why) {
    failed = 1
    print "invalid voice evidence", why, id, role > "/dev/stderr"
    exit 1
}
function trial(n, loss, workers, pair) {
    order[++trials] = n "/" loss "/" workers "/" pair
}
BEGIN {
    split("2 6 25", tier, " ")
    for (i=1; i<=3; ++i) {
        trial(tier[i], 0, 1, 1)
        trial(tier[i], 2, 1, 1)
    }
    trial(50, 0, 1, 1); trial(50, 0, 2, 1)
    trial(50, 2, 2, 1); trial(50, 2, 1, 1)
    trial(50, 2, 1, 2); trial(50, 2, 2, 2)
    trial(50, 0, 2, 2); trial(50, 0, 1, 2)
    timecols = " rotate_ms elapsed_ms p50_ms p95_ms max_ms late_ticks"
    fields["sender"] = "frames udp_bytes opus_bytes late_wakes" timecols
    fields["receiver"] = "decoded plc udp_bytes" timecols
    fields["relay"] = "udp_in_bytes udp_out_bytes copies dropped dropped_bytes"
}
$1=="voice" || $1=="voice_trace" {
    role = $2
    if ($3 !~ /^slots=[0-9]+$/ || $4 !~ /^loss_pct=[0-9]+$/ ||
        $5 !~ /^workers=[0-9]+$/ || $6 !~ /^pair=[0-9]+$/) fail("identity")
    id = substr($3,7) "/" substr($4,10) "/" substr($5,9) "/" substr($6,6)
    if (id != order[++seen[$1,role]]) fail("order")
    if ($1=="voice_trace") {
        if (role !~ /^(sender|receiver|dispatch)$/ || NF!=257 || $7!="ms") fail("trace")
        for (i=8; i<=NF; ++i) {
            if ($i !~ /^[0-9]+[.][0-9]+$/ || $i+0>100000) fail("sample")
            sample[id,role,i-8] = $i+0
            if ($i+0>20) ++late[id,role]
        }
    } else {
        if (!(role in fields) || NF!=6+split(fields[role], names, " ")) fail("summary")
        for (i=7; i<=NF; ++i) {
            key = names[i-6]
            if (split($i, kv, "=")!=2 || kv[1]!=key) fail("field")
            if (key ~ /_ms$/) {
                if (kv[2] !~ /^[0-9]+[.][0-9]+$/ || kv[2]+0>100000) fail(key)
            } else if (kv[2] !~ /^[0-9]+$/) fail(key)
            val[id,role,key] = kv[2]+0
        }
    }
}
# Verify each nearest rank, including ties, without a nonportable array sort.
function rank_ok(rank, value,    k,x,below,equal) {
    for (k=0; k<250; ++k) {
        x = sample[id,role,k]
        if (x<value) ++below
        if (x==value) ++equal
    }
    return below<rank && rank<=below+equal
}
END {
    if (failed) exit 1
    for (role in fields)
        if (seen["voice",role]!=trials ||
            seen["voice_trace",(role=="relay" ? "dispatch" : role)]!=trials) fail("count")
    for (i=1; i<=trials; ++i) {
        id = order[i]
        split(id,a,"/")
        n=a[1]+0; fan=(n==2 ? 1 : 4)
        offered=250*n*fan; drops=offered*a[2]/100
        bytes=val[id,"sender","udp_bytes"]; opus=val[id,"sender","opus_bytes"]
        out=val[id,"relay","udp_out_bytes"]; erased=val[id,"relay","dropped_bytes"]
        if (val[id,"sender","frames"]!=250*n || opus<=0 || opus>=bytes ||
            val[id,"relay","udp_in_bytes"]!=bytes || out<=0 ||
            out+erased!=bytes*fan || (erased>0)!=(drops>0) ||
            val[id,"relay","copies"]!=offered-drops || val[id,"relay","dropped"]!=drops ||
            val[id,"receiver","decoded"]!=offered-drops || val[id,"receiver","plc"]!=drops ||
            val[id,"receiver","udp_bytes"]!=out) fail("accounting")
        base=n "/" a[2] "/1/" a[4]
        if (val[base,"sender","udp_bytes"]!=bytes || val[base,"sender","opus_bytes"]!=opus ||
            val[base,"relay","udp_out_bytes"]!=out) fail("paired bytes")
        if (late[id,"dispatch"]+0!=val[id,"sender","late_wakes"]) fail("dispatch count")
        for (k=0; k<250; ++k)
            if (sample[id,"dispatch",k]>sample[id,"sender",k]) fail("dispatch order")
        for (r=0; r<2; ++r) {
            role=(r==0 ? "sender" : "receiver")
            elapsed=4980+sample[id,role,249]
            error=val[id,role,"elapsed_ms"]-elapsed
            if (error>0.0000001 || error< -0.0000001 || val[id,role,"rotate_ms"]<=0 ||
                val[id,role,"rotate_ms"]!=sample[id,role,125] || val[id,role,"p50_ms"]<=0 ||
                !rank_ok(125,val[id,role,"p50_ms"]) || !rank_ok(238,val[id,role,"p95_ms"]) ||
                !rank_ok(250,val[id,role,"max_ms"]) ||
                val[id,role,"late_ticks"]!=late[id,role]+0) fail("timing")
        }
    }
}
