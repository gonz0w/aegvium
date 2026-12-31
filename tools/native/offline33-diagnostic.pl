# SPDX-License-Identifier: BSD-3-Clause
# Read-only observer for the disposable OpenBSD 8.0 offline33 fixture.
use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use Fcntl qw(O_RDONLY O_NOFOLLOW S_ISREG);

# The signed base80 etc.tgz routes <29> (daemon.notice) to both files.
my $stock = '65ba23dc043f0156dc1b9343b82ff20ec96a982f6c742c6a7868828bd706d94f';
my @steps = qw(prestart begin first restart second stopped);
my @expected = (0, 0, 1, 0, 1, 0);

sub snapshot {
    my ($path) = @_;
    sysopen(my $fh, $path, O_RDONLY | O_NOFOLLOW) or die "open failed\n";
    my @st = stat $fh;
    die "unsafe metadata\n" unless @st && S_ISREG($st[2]) && !$st[4]
        && $st[3] == 1 && $st[7] <= 8388608;
    my $buf = '';
    while (length($buf) < $st[7]) {
        my $n = sysread($fh, $buf, $st[7] - length($buf), length($buf));
        die "short read\n" unless defined $n && $n > 0;
    }
    my @now = lstat $path;
    die "changed file\n" unless @now && "@now[0,1,2,3,4,7,9,10]" eq "@st[0,1,2,3,4,7,9,10]";
    close $fh or die "close failed\n";
    return ["$st[0],$st[1]", $buf];
}

sub delta {
    my ($step, $snap, $mark) = @_;
    my ($id, $buf) = @$snap;
    die "partial log\n" if length($buf) && substr($buf, -1) ne "\n";
    my $offset = 0;
    if ($step) {
        my ($len, $hash) = $mark =~ /\A\Q$id\E,(0|[1-9][0-9]{0,6}),([a-f0-9]{64})\z/;
        die "changed baseline\n" unless defined $len && $len <= length($buf)
            && sha256_hex($step, ":", substr($buf, 0, $len)) eq $hash
            && (!$len || substr($buf, $len - 1, 1) eq "\n");
        $offset = $len;
    }
    my $text = substr($buf, $offset);
    # The controller establishes stopped owners and empty histories before
    # prestart. Bind the whole boot prefix, then check every appended byte.
    die "ambiguous log\n" if $text =~ /\0/ || ($step && $text =~ /last message repeated/i);
    die "prior diagnostic\n" if !$step && $text =~ /aegvium:|inspector-reported/i;
    my $line;
    while ($text =~ /^([^\n]*(?:inspector-reported|aegvium: qualified=)[^\n]*)$/mg) {
        die "duplicate in destination\n" if defined $line;
        $line = $1;
        die "invalid diagnostic\n" unless $line =~ m{
            \A [A-Z][a-z]{2}[ ][ 0-3][0-9][ ][0-9]{2}:[0-9]{2}:[0-9]{2}[ ]
            [A-Za-z0-9_.-]+[ ]aegvium:[ ]qualified=0[ ]source=inspector-reported[ ]
            seq=1[ ]lost=0[ ]overwritten=0[ ]total=1[ ]result=5[ ]flags=7[ ]
            prejob=0[ ]gap=0[ ]invalid=0[ ]sink_lost=0[ ]
            supervisor_phase=[0-9]{1,10}[ ]supervisor_target=[0-9]{1,10}[ ]offline_steps=1,2,9\z
        }x;
    }
    die "unexpected destination count\n" if defined($line) != $expected[$step];
    return ($line, join(',', $id, length($buf), sha256_hex($step + 1, ":", $buf)));
}

sub observe {
    my ($config, $daemon, $messages, @args) = @_;
    die "unknown routing\n" unless $config eq $stock;
    die "aliased destinations\n" if $daemon->[0] eq $messages->[0];
    my $step = 0;
    if (@args) {
        die "invalid checkpoint\n" unless @args == 3 && $args[0] =~ /\A[1-5]\z/;
        $step = shift @args;
    }
    my ($left, $a) = delta($step, $daemon, $args[0]);
    my ($right, $b) = delta($step, $messages, $args[1]);
    my $n = $expected[$step];
    die "different destination records\n" if $n && $left ne $right;
    my $next = $step == $#steps ? 'END' : join(' ', $step + 1, $a, $b);
    return "DIAG stage=$steps[$step] daemon=$n messages=$n logical=$n\n$next\n";
}

unless (caller) {
    die "OpenBSD only\n" unless $^O eq 'openbsd';
    my $config = snapshot('/etc/syslog.conf');
    print observe(sha256_hex($config->[1]), snapshot('/var/log/daemon'),
        snapshot('/var/log/messages'), @ARGV);
}
1;
