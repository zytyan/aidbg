"""The same read-only command sequences run inside GDB and over MCP."""
def verify_commands(run):
    def expect(command, expected):
        result = run(command).rstrip("\n")
        assert result == expected, (command, result, expected)

    # A connection scan from an actual memcached session, reduced to this fixture.
    expect("set variable $limit=3", "")
    expect("set var $i=0", "")
    expect(r"""while $i < $limit
    if conns[$i]
        printf "idx=%d bytes=%d used=%ld\n", $i, conns[$i]->rbytes, conns[$i]->rcurr-conns[$i]->rbuf
    else
        printf "idx=%d empty\n", $i
    end
    set $i=$i+1
end""", "idx=0 bytes=9 used=3\nidx=1 bytes=9 used=3\nidx=2 empty")
    expect('printf "slots=%d", $i', "slots=3")
    expect("""set $j=0
while 1
  set $j=$j+1
  if $j==1
    loop_continue
  end
  if $j==3
    loop_break
  end
  output $j
end""", "2")
    expect("set $j += 4", "")
    expect("set $j++", "")
    expect("output $j", "8")
    expect("set $peer = &first", "")
    expect("output $peer->rbytes", "9")
    run("p 23")
    run("p 45")
    expect("output $$ + $", "68")
    run("p &first")
    expect("output $->rbytes", "9")
    run("x/2ub storage")
    expect('printf "%d %d", $__, $_ == &storage[1]', "101 1")
    run("find/b &storage, +9, 114")
    expect('printf "%d %d", $numfound, $_ == &storage[2]', "1 1")

    # A branch must re-read the current value on every visit. C truth
    # conversion cannot round fractional values to integers first.
    expect("set $ratio=0.25", "")
    expect("""while $ratio > 0
    if $ratio
        printf "%d ", (int)($ratio*8)
    end
    set $ratio=$ratio-0.125
end""", "2 1 ")
