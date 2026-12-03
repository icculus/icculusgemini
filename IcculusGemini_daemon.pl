#!/usr/bin/perl -w -T
#-----------------------------------------------------------------------------
#
# IcculusGemini; a simple Gemini server written in Perl.
#
# Please see the file LICENSE.txt in the source's root directory.
#
#  This file written by Ryan C. Gordon.
#
#-----------------------------------------------------------------------------

use strict;          # don't touch this line, nootch.
use warnings;        # don't touch this line, either.
use IO::Select;      # bleh.
use POSIX;           # bloop.

#-----------------------------------------------------------------------------#
#             CONFIGURATION VARIABLES: Change to suit your needs...           #
#-----------------------------------------------------------------------------#

# A list of allowed hostnames and the path where their data resides, in case
# you want to split this up by vhosts. Hostnames must be lowercased here!
# A specific hostname must match exactly. If none match, the request is
# rejected. Any number of hosts can use the same path. A special case of a
# hostname of '*' will match anything, and is checked last if no other
# hostname matched. If you don't care, that can be your only entry:
#  { '*' => '/geminispace' }
my %geminihosts = (
    #'example.com' => '/geminispace-example.com',
    #'icculus.org' => '/geminispace',
    '*' => '/geminispace'
);

# This is the path to the server's private SSL key. If it's undef, we can't
# run for socket connections, as Gemini requires TLS. If wrapped in something
# like stunnel or socat, so we only have to talk plaintext to stdio, this
# can be undef. If the server runs as root, it won't drop root privs until
# after it has read the SSL files.
my $server_key = '/etc/dovecot/private/dovecot.pem';

# This is the path to the server's SSL certificate. See notes on $server_key.
my $server_cert = '/etc/dovecot/dovecot.pem';

# The processes' path is replaced with this string, for security reasons, and
#  to satisfy the requirements of Taint mode. Make this as simple as possible.
my $safe_path = '/usr/bin:/usr/local/bin';

# This is the TCP port that clients should use to connect to this server.
# This is mostly used when daemonized. Specify the port on which to listen for
#  incoming connections. The RFC standard Gemini port is 1965.
my $geminiport = 1965;

# Turn the process into a daemon. This will handle creating/answering socket
#  connections, and forking off children to handle them. This flag can be
#  toggled via command line options (--daemonize, --no-daemonize, -d), but
#  this sets the default. Daemonizing tends to speed up processing (since the
#  script stays loaded/compiled), but may cause problems on systems that
#  don't have a functional fork() or IO::Socket::SSL package. If you don't
#  daemonize, this program reads requests from stdin and writes results to
#  stdout, which makes it suitable for command line use or execution from
#  systemd and equivalents. BUT NOTE: Gemini requires a TLS connection, so
#  if you aren't daemonizing, you'll need to stick socat or stunnel between
#  inetd/systemd and this program.
my $daemonize = 0;

# Set this to drop privileges by setting uid and gid to these values. Set
# to undef to not attempt to drop privs.
# Note that we don't have to run as root to bind the port, since the default
# port is > 1024, but you might need to be root at startup to access the
# SSL cert and private key.
my $wanted_uid = 305;
my $wanted_gid = 200;

# This is only used when daemonized. Specify the maximum number of Gemini
#  requests to service at once. A separate child process is fork()ed off for
#  each request, and if there are more requests then this value, the extra
#  clients will be made to wait until some of the current requests are
#  serviced. 5 to 10 is usually a good number. Set it higher if you get a
#  massive amount of Gemini requests simultaneously.
my $max_connects = 10;

# This is how long, in seconds, before an idle connection will be summarily
#  dropped. This prevents abuse from people hogging a connection without
#  actually sending a request, without this, enough connections like this
#  will block legitimate ones. At worst, they can only block for this long
#  before being booted and thus freeing their connection slot for the next
#  guy in line. Setting this to undef lets people sit forever, but removes
#  reliance on the IO::Select package. Note that this timeout is how long
#  the user has to complete the read_request() function, so don't set it so
#  low that legitimate lag can kill them. The default is usually safe.
my $read_timeout = 15;

# Set this to non-zero to log all Gemini requests via the standard Unix
#  syslog facility (requires Sys::Syslog qw(:DEFAULT setlogsock) ...)
my $use_syslog = $daemonize;

#-----------------------------------------------------------------------------#
#     The rest is probably okay without you laying yer dirty mits on it.      #
#-----------------------------------------------------------------------------#

my $version = '0.0.3';

# This is the maximum size, in bytes, that a Gemini request can be. This is
#  to prevent malicious Gemini clients from trying to fill all of system
#  memory. 1024 is mandated by the Gemini spec.
my $max_request_size = 1024;


sub log_info {
    my $msg = shift;
    if ($use_syslog) {
        syslog("info", $msg);
    } else {
        print STDERR $msg;
    }
}

sub read_request {
    my $socket_in = shift;
    my $retval = '';
    my $count = 0;
    my $s = undef;
    my $elapsed = undef;
    my $starttime = undef;

$read_timeout = undef;   # !!! FIXME: this doesn't work with SSL sockets.
    if (defined $read_timeout) {
        $s = new IO::Select();
        $s->add(fileno($socket_in));
        $starttime = time();
        $elapsed = 0;
    }

    while (1) {
        if (defined $read_timeout) {
            my $ready = scalar($s->can_read($read_timeout - $elapsed));
            return undef if (not $ready);
            $elapsed = (time() - $starttime);
        }

        my $ch;
        my $rc = sysread($socket_in, $ch, 1);
        return undef if ($rc != 1);

        $retval .= $ch;
        $count++;
        return $retval if ($ch eq "\012");
        return $retval if ($count >= $max_request_size);
    }

    return undef;  # shouldn't ever hit this.
}

sub escape_uri {  # https://stackoverflow.com/a/33677462
    my $str = shift;
    $str =~ s/([^^A-Za-z0-9\-_.!~*'()])/ sprintf "%%%02x", ord $1 /eg;
    return $str;
}

sub unescape_uri {  # https://stackoverflow.com/a/33677462
    my $str = shift;
    $str =~ s/\+/ /g;
    $str =~ s/%([A-Fa-f\d]{2})/chr hex $1/eg;
    return $str;
}

sub reply_string {
    my $socket_out = shift;
    my $code = shift;
    my $msg = shift;
    my $retval = shift;
    print $socket_out "$code $msg\r\n";
    return $retval;
}

sub reply_bad_request {
    my $socket_out = shift;
    my $msg = shift;
    return reply_string($socket_out, 59, $msg, 1);
}

sub reply_server_failure {
    my $socket_out = shift;
    my $msg = shift;
    return reply_string($socket_out, 40, $msg, 1);
}

sub reply_not_found {
    my $socket_out = shift;
    my $msg = shift;
    return reply_string($socket_out, 51, $msg, 1);
}

sub calculate_mimetype {
    my $ext = shift;

    my $mimetype = undef;
    if (defined $ext) {
        $ext =~ tr/A-Z/a-z/;
        if (($ext eq 'gmi') || ($ext eq 'gemini')) {  # probably not in /etc/mime.types, just pick it directly, since it's crucial.
            $mimetype = 'text/gemini';
        } elsif (open(my $mtfh, '<', '/etc/mime.types')) {
            while (<$mtfh>) {
                chomp;
                s/#.*//;  # drop comments.
                s/\A\s+//;  # trim whitespace
                s/\s+\Z//;
                next if $_ eq '';
                my ($mime_type, @extensions) = split /\s+/, $_;
                foreach (@extensions) {
                    tr/A-Z/a-z/;
                    if ($ext eq $_) {
                        $mimetype = $mime_type;
                        last;
                    }
                }
                last if defined $mimetype;
            }
            close($mtfh);
        }
    }
    $mimetype = 'application/octet-stream' if not defined $mimetype;  # uhhh...bad default?
    return $mimetype;
}

sub serve_static_file {
    use File::Copy;

    my $socket_out = shift;
    my $path = shift;
    if (!open(FH, '<', $path)) {
        return reply_server_failure($socket_out, "Failed to open file, try again later?");
    }

    my $ext = undef;
    if ($path =~ /\.(.*?)\Z/) {
        $ext = $1;
    }

    my $mimetype = calculate_mimetype($ext);
    print $socket_out "20 $mimetype\r\n";
    copy(\*FH, $socket_out);
    close(FH);

    return 0;
}

sub serve_directory {
    my $socket_out = shift;
    my $fspath = shift;
    my $path = shift;
    my $basereq = shift;
    my $host = shift;
    my $port = shift;

    if (!opendir(DH, $fspath)) {
        return reply_server_failure($socket_out, "Can't open directory, try again later?");
    }

    my $showpath = ($path eq '') ? '/' : $path;

    print $socket_out "20 text/gemini\r\n";
    print $socket_out "# Index of $showpath\n\n";

    my $parentdir = undef;
    if (($path ne '') && ($path ne '/')) {
        my @parts = split /\//, $path;
        my $total = scalar(@parts);
        $parentdir = '';
        if ($total > 1) {
            pop @parts;
            $parentdir = join('/', @parts);
        }
    }

    if (defined $parentdir) {
        my $escparentdir = escape_uri($parentdir);
        print $socket_out "=> $basereq/$escparentdir Parent Directory\n";
    }

    my $escpath = escape_uri($path);

    foreach (sort(readdir(DH))) {
        my $fname = $_;
        next if $fname eq '.';
        next if $fname eq '..';
        my $escfname = escape_uri($fname);
        my $escsep = ($escpath eq '') ? '' : '/';
        print $socket_out "=> $basereq/$escpath$escsep$escfname $fname\n";
    }
    closedir(DH);

    print $socket_out "\n";
    print $socket_out "IcculusGemini Server at $host Port $port\n";
    print $socket_out "=> https://github.com/icculus/icculusgemini IcculusGemini source code\n";
    print $socket_out "\n";

    return 0;
}

sub get_geminispace_from_hostname {
    my $host = shift;
    if ($host ne '*') {
        return $geminihosts{$host} if defined($geminihosts{$host});
        return $geminihosts{'*'} if defined($geminihosts{'*'});
    }
    return undef;
}

sub gemini_mainline {
    my $socket_in = shift;
    my $socket_out = shift;

    drop_privileges();

    my $request_string = read_request($socket_in);

    my $syslog_text;
    if (not defined $request_string) {
        $syslog_text = "input timeout on gemini request. Dropped client.\n";
        reply_bad_request($socket_out, $syslog_text);  # tell the client, if they care.
        log_info($syslog_text);
    } else {
        my $stripped_request_string = "$request_string";
        $stripped_request_string =~ s/\r\n\Z//;
        $syslog_text = "gemini request: \"$stripped_request_string\"\n";
        $syslog_text =~ s/%/%%/g;

        log_info($syslog_text);

        if ($request_string =~ /\A(.*?)\:\/\/(.*?)(\/.*?|)(\?.*|)\r\n\Z/) {
            my $protocol = $1;
            my $host = $2;
            my $path = unescape_uri($3);
            my $arg = ($4 eq '') ? undef : substr($4, 1);  # drop the '?'

            $host =~ tr/A-Z/a-z/;   # lowercase it.
            $path =~ s#\A/+##;  # turn '/foo/bar' into 'foo/bar'.
            $path =~ s#//#/#g;  # turn 'foo//bar' into 'foo/bar'.
            $path =~ s#/+\Z##;  # turn 'foo/bar/' into 'foo/bar'.

            my $geminispace = get_geminispace_from_hostname($host);

            if ($protocol ne 'gemini') {
                return reply_bad_request($socket_out, "Unexpected request protocol '$protocol'.");
            } elsif (not defined $geminispace) {
                return reply_bad_request($socket_out, "Unexpected request host '$host'.");
            } elsif ($path =~ /(\A|\/)(\.|\.\.)(\/|\Z)/) {
                return reply_bad_request($socket_out, "Bogus request path '$path'.");
            } elsif ((defined $arg) && ($arg =~ /\#/)) {
                return reply_bad_request($socket_out, "Requests URI may not have fragment section.");  # so says the protocol spec.
            }

            $arg = unescape_uri($arg) if defined $arg;

            my $fspath = "$geminispace/$path";
            $fspath =~ s#/+\Z##;
            if ( -d $fspath ) {
                if ( -f "$fspath/index.gemini") {
                    $fspath = "$fspath/index.gemini"
                } elsif ( -f "$fspath/index.gmi") {
                    $fspath = "$fspath/index.gmi"
                } elsif ( -f "$fspath/index.gmi") {
                    $fspath = "$fspath/index.gmi"
                } elsif ( -f "$fspath/index.txt") {
                    $fspath = "$fspath/index.txt"
                } else {
                    my $portstr = ($geminiport != 1965) ? ":$geminiport" : '';
                    my $basereq = "$protocol://$host$portstr";
                    return serve_directory($socket_out, $fspath, $path, $basereq, $host, $geminiport);
                }
            }

            if (( -f $fspath ) && ( -x $fspath )) {
                $ENV{'GEMINISPACE'} = $geminispace;
                $ENV{'GEMINIPORT'} = $geminiport;
                $ENV{'GEMINIPROTOCOL'} = $protocol;
                $ENV{'GEMINIHOST'} = $host;
                $ENV{'GEMINIPATH'} = $path;
                if (defined $arg) { $ENV{'GEMINIARG'} = $arg; } else { delete $ENV{'GEMINIARG'}; }
                $ENV{'GEMINIREQ'} = $stripped_request_string;
                $ENV{'GEMINIREMOTEIP'} = $ENV{'TCPREMOTEIP'};
                $ENV{'ICCULUSGEMINIVERSION'} = $version;

                if (open(my $ph, '-|', $fspath)) {
                    my $mimetype = undef;
                    if ($fspath =~ /\.(.*?)\Z/) {
                        $mimetype = calculate_mimetype($1);
                    }

                    # if no extension, we expect the program to report the mimetype.
                    my $response = (defined $mimetype) ? "20 $mimetype\r\n" : '20 ';
                    print $socket_out $response;
                    while (<$ph>) {
                        print $socket_out $_;
                    }
                    close($ph);
                } else {
                    log_info("Failed to execute '$fspath': $!");
                    return reply_server_failure($socket_out, "Internal server error.");
                }
            } elsif ( -f $fspath ) {
                return serve_static_file($socket_out, $fspath);
            } else {
                return reply_not_found($socket_out, "The requested resource could not be found at this time.");
            }
        } else {
            return reply_bad_request($socket_out, "Bogus request.");
        }
    }

    return 0;
}

sub log_info_and_die {
    my $err = shift;
    $err .= "\n";
    $err =~ s/%/%%/g;
    log_info($err);
    die($err);
}

sub go_to_background {
    use POSIX 'setsid';
    open STDIN,'/dev/null' or log_info_and_die("Can't read '/dev/null': $!");
    open STDOUT,'>/dev/null' or log_info_and_die("Can't write '/dev/null': $!");
    # fork once, so launching process regains control.
    defined(my $pid=fork) or log_info_and_die("Can't fork: $!");
    exit if $pid;
    # become session group leader, so we have no controlling terminal.
    setsid or log_info_and_die("Can't start new session: $!");
    # fork again; group leader (and chance of controlling terminal) vanishes.
    defined($pid=fork) or log_info_and_die("Can't fork: $!");
    exit(0) if $pid;
    open STDERR,'>&STDOUT' or log_info_and_die("Can't duplicate stdout: $!");
    chdir('/') or log_info_and_die("Can't chdir to '/': $!");
    log_info("Daemon process is now detached");
}


sub drop_privileges {
    delete @ENV{qw(IFS CDPATH ENV BASH_ENV)};
    $ENV{'PATH'} = $safe_path;
    $) = $wanted_gid if (defined $wanted_gid);
    $> = $wanted_uid if (defined $wanted_uid);
}


sub signal_catcher {
    my $sig = shift;
    log_info("Got signal $sig. Shutting down.");
    exit 0;
}


my @kids;
use POSIX ":sys_wait_h";
sub reap_kids {
    my $i = 0;
    my $x = scalar(@kids);
    while ($i < scalar(@kids)) {
        my $rc = waitpid($kids[$i], &WNOHANG);
        if ($rc != 0) {  # reaped a zombie.
            splice(@kids, $i, 1); # take it out of the array.
        } else {  # still alive, try next one.
            $i++;
        }
    }

    $SIG{CHLD} = \&reap_kids;  # make sure this works on crappy SysV systems.
}


sub daemon_upkeep {
    # does nothing at the moment.
}


# Mainline.

foreach (@ARGV) {
    $daemonize = 1, next if $_ eq '--daemonize';
    $daemonize = 1, next if $_ eq '-d';
    $daemonize = 0, next if $_ eq '--no-daemonize';
    die("Unknown command line \"$_\".\n");
}

$use_syslog = 1 if $daemonize;

if ($use_syslog) {
    use Sys::Syslog qw(:DEFAULT setlogsock);
    setlogsock("unix");
    openlog("geminid", "user") or die("Couldn't open syslog: $!\n");
}


my $retval = 0;
if (not $daemonize) {
    # If set, systemd accepted a TCP socket on our behalf. stdin/stdout need TLS.
    # If not set, assume this is local testing and stdout is a terminal or whatever.
    if (defined $ENV{'REMOTE_ADDR'}) {
        # Coming over a socket? It needs TLS support.
        log_info_and_die("No TLS certificate specified in server config!") if not defined $server_cert;
        log_info_and_die("No TLS private key specified in server config!") if not defined $server_key;
        $ENV{'TCPREMOTEIP'} = $ENV{'REMOTE_ADDR'};
        # Have to do TLS; assuming this is a socket that came from
        # inetd/systemd/etc.
        my $ssl = IO::Socket::SSL->start_SSL(\*STDIN,
            SSL_server    => 1,
            SSL_cert_file => $server_cert,
            SSL_key_file  => $server_key,
        ) or log_info_and_die("TLS handshake failed: $!");
        exit(gemini_mainline($ssl, $ssl));
    } else {
        $ENV{'TCPREMOTEIP'} = 'localhost';
        exit(gemini_mainline(\*STDIN, \*STDOUT));
    }
}

# The daemon.

log_info("IcculusGemini daemon starting up...");

# Always need TLS support for daemon mode, since it only talks over real sockets.
log_info_and_die("No TLS certificate specified in server config!") if not defined $server_cert;
log_info_and_die("No TLS private key specified in server config!") if not defined $server_key;

go_to_background();

# reap zombies from client forks...
$SIG{CHLD} = \&reap_kids;
$SIG{TERM} = \&signal_catcher;
$SIG{INT} = \&signal_catcher;


use IO::Socket::SSL;
my $listensock = IO::Socket::IP->new(LocalHost => '::',
                                     LocalPort => $geminiport,
                                     #Type => SOCK_STREAM,
                                     ReuseAddr => 1,
                                     Listen => $max_connects);

log_info_and_die("couldn't create listen socket: $!") if (not $listensock);

my $selection = new IO::Select( $listensock );

log_info("Now accepting connections (max $max_connects simultaneous on port $geminiport).");

while (1)
{
    # prevent connection floods.
    daemon_upkeep(), sleep(1) while (scalar(@kids) >= $max_connects);

    # if timed out, do upkeep and try again.
    daemon_upkeep() while not $selection->can_read(10);

    # we've got a connection!
    my $client = $listensock->accept();
    if (not $client) {
        log_info("accept() failed: $!");
        next;
    }

    my $ip = $client->peerhost();
    log_info("connection from $ip");

    my $kidpid = fork();
    if (not defined $kidpid) {
        log_info("fork() failed: $!");
        close($client);
        next;
    }

    if ($kidpid) {  # this is the parent process.
        close($client);  # parent has no use for client socket.
        push @kids, $kidpid;
    } else {
        close($listensock);   # child has no use for listen socket.

        $ENV{'TCPREMOTEIP'} = $ip;

        IO::Socket::SSL->start_SSL(
            $client,
            SSL_server    => 1,
            SSL_cert_file => $server_cert,
            SSL_key_file  => $server_key,
        ) or die "TLS handshake failed: $SSL_ERROR";

        my $retval = gemini_mainline($client, $client);
        $client->close();
        exit $retval;  # kill child.
    }
}

close($listensock);  # shouldn't ever hit this.
exit $retval;

# end of IcculusGemini_daemon.pl ...

