# IcculusGemini

## What is this?

This is a simple Gemini server.

Read more about Gemini here: https://geminiprotocol.net/

Need a Gemini client? I like Lagrange: https://git.skyjake.fi/gemini/lagrange


## To use this:

- Gemini requires TLS; you need an SSL certificate and private key. If you
  already have one on your server for Apache, etc, you can use the same one.
- Edit the variables at the top of the script if you want, but the defaults
  are probably mostly fine. Make sure the `$server_key` and `$server_cert`
  variables are pointing at your SSL cert and private key!
- By default, it looks for files to serve and programs to run in
  "/geminispace" ... make sure the scripts from this source tree's
  geminispace directory are there, or wherever you edited the script to look.
- Hook it up to systemd, if you want: copy the files from the "systemd"
  directory to /etc/systemd/system (or wherever your distro wants them),
  make sure they point to the perl script and run:
  ```bash
  sudo systemctl daemon-reload
  sudo systemctl enable gemini.socket
  sudo systemctl start gemini.socket
  ```
- Systemd listens for connections, and then launches the Gemini daemon,
  passing the socket to it. For low-traffic servers, this is fine, but it
  might be more efficient to have the daemon running all the time listening
  for connections itself. If you want to do that, run the script:
  ```bash
  sudo ./IcculusGopher_daemon.pl -d
  ```

You don't necessarily have to run the script as root, but after startup,
the script can drop privileges.

The first part of a connection's request's selector will be used to decide
what content to serve:

- If it's a directory, it'll look for various default files to serve:
  index.gemini, index.gmi, index.txt in that order. Failing that, it'll serve
  a generated 'text/gemini' document to list the directory contents, like
  Apache does for web requests.
- If it's a file, and the file is _NOT_ marked executable, it will serve it
  with a reasonable mime-type.
- If it's a file, and the file is marked executable, it will run it instead
  of serving it, and serve its output as the content.


## Programs

The server will report their mimetype based on the file extension, so that
the program should just send literally the content to stdout and terminate
when done. So an executable file named "x.jpg" should output a single JPEG
image and nothing else; the server will report the success header and the
mimetype ("image/jpg") before handing off to the program.

If the program does not have an extension, it _MUST_ start by outputting:

```
mime/type\r\n
```

(that is: a string of the mime type to be served, then a carriage return and
line feed character.)

After that, the output should be the content to be served, as usual.

These environment variables set for the handler program:

- `GEMINISPACE`: where the programs are run from ("/geminispace" by default).
- `GEMINIHOST`: The current server's hostname, for use in replies that are
  intended to direct the client to the same server. This is what the client
  listed in their request, in case you support multiple domain names.
- `GEMINIPORT`: The port the Gemini server is listening on, for use in replies
  that are intended to direct the client to the same server. If it's 1965, it's
  the default port and doesn't need to be specified in URIs.
- `GEMINIPROTOCOL`: This is always "gemini" at the moment.
- `GEMINIPATH`: the path requested by the client.
- `GEMINIARG`: If the request had a '?' argument, it will be here, without the
  leading '?' character. If no arg was specified by the client, this
  environment variable will not be set.
- `GEMINIREQ`: The actual request string sent by the client, without the
  trailing CRLF bytes.
- `GEMINIREMOTEIP`: The client's IP address. If running from actual stdin and
  not a socket at all, this will be 'localhost'.
- `ICCULUSGEMINIVERSION`: The version string for the server.

What the handler does is entirely up to it. The only requirement is that it
print "20 mime/type\r\n" and then print whatever relevant content to stdout.


## Etc

Basic logging is done to the syslog (or journalctl on systemd).

Questions? Ask me.  icculus@icculus.org

--ryan.

