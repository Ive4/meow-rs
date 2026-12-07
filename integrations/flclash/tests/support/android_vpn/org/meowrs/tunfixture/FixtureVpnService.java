package org.meowrs.tunfixture;

import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.ResultReceiver;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import com.follow.clash.core.rust.Mobile;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONObject;

public final class FixtureVpnService extends VpnService {
    static final String TAG = "MeowAndroidTun";
    private static final String VPN_ADDRESS = "198.18.20.1";
    private static final String PEER_ADDRESS = "10.0.2.2";
    private static final int PEER_PORT = 17720;
    private static final int MTU = 1500;
    private static final String OPTIONS =
        "{\"mtu\":1500,\"ipv6\":false,\"routes\":[\"10.0.2.2/32\"]}";
    private static final byte[] PAYLOAD = "meow VpnService fixture".getBytes(StandardCharsets.UTF_8);

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        ResultReceiver result = intent.getParcelableExtra("receiver");
        new Thread(() -> {
            try {
                runChecks(result);
                report(result, 1, "PASS android_tun_fd_and_protection");
            } catch (Throwable failure) {
                Log.e(TAG, "Android VPN fixture failed", failure);
                report(result, 2, "FAIL " + failure);
            } finally {
                stopSelf(startId);
            }
        }, "meow-vpn-test").start();
        return START_NOT_STICKY;
    }

    private void runChecks(ResultReceiver result) throws Exception {
        require(VpnService.prepare(this) == null, "VPN authorization is missing");
        report(result, 0, "VPN authorization granted");
        tcpEcho();
        udpEcho();
        report(result, 0, "TCP and UDP echo peer reachable before VPN");
        setupCore();
        Handler first = new Handler();
        String device;
        int firstProtection;
        try {
            device = startVpn(first);
            tcpEcho();
            int afterTcp = first.protectedSockets.get();
            require(afterTcp > 0, "TCP must use VpnService.protect");
            udpEcho();
            require(first.protectedSockets.get() > afterTcp, "UDP must use VpnService.protect");
            report(result, 0, "TCP and UDP forwarded through protected sockets");

            first.allowProtection = false;
            try {
                tcpEcho();
                throw new AssertionError("outbound succeeded after protection was denied");
            } catch (IOException expected) {
                require(first.denied.get() > 0, "the outbound never asked for protection");
            } finally {
                first.allowProtection = true;
            }
            tcpEcho();
            report(result, 0, "Denied socket protection prevented forwarding");

            rejectReplacement();
            require(descriptorCount(device) == 1, "rejected replacement closed the active VPN");
            int before = first.protectedSockets.get();
            tcpEcho();
            udpEcho();
            require(first.protectedSockets.get() >= before + 2, "old protection handler was lost");
            firstProtection = first.protectedSockets.get();
            report(result, 0, "Rejected descriptor closed and active VPN kept forwarding");
        } finally {
            Mobile.stopTun();
        }

        assertStopped(device);
        tcpEcho();
        require(first.protectedSockets.get() == firstProtection, "stopped VPN still handled traffic");
        report(result, 0, "Stop released the VPN descriptor and restored direct traffic");

        Handler second = new Handler();
        try {
            device = startVpn(second);
            tcpEcho();
            udpEcho();
            require(second.protectedSockets.get() >= 2, "restart did not install its own protection handler");
            require(first.protectedSockets.get() == firstProtection, "restart reused a stale handler");
        } finally {
            Mobile.stopTun();
        }
        assertStopped(device);
        report(result, 0, "Restart forwarded traffic using its new handler");
    }

    private void setupCore() throws Exception {
        File home = getFilesDir();
        File profile = new File(home, "fixture.yaml");
        String yaml = "mode: rule\nipv6: false\nrules: ['MATCH,DIRECT']\n";
        try (FileOutputStream file = new FileOutputStream(profile)) {
            file.write(yaml.getBytes(StandardCharsets.UTF_8));
        }
        JSONObject init = new JSONObject().put("home-dir", home.getAbsolutePath()).put("version", 35);
        JSONObject setup = new JSONObject().put("base",
            new JSONObject().put("path", profile.getAbsolutePath()).put("overlay", yaml));
        CompletableFuture<String> completion = new CompletableFuture<>();
        Mobile.quickSetup(init.toString(), setup.toString(),
            reply -> completion.complete(new String(reply, StandardCharsets.UTF_8)));
        String failure = completion.get(15, TimeUnit.SECONDS);
        require(failure.isEmpty(), "quickSetup failed: " + failure);
    }

    private String startVpn(Handler handler) throws Exception {
        try (ParcelFileDescriptor vpn = new Builder().setSession("meow-rs JNI fixture")
            .setMtu(MTU).addAddress(VPN_ADDRESS, 30).addRoute(PEER_ADDRESS, 32)
            .addAllowedApplication(getPackageName()).establish()) {
            require(vpn != null, "VpnService did not grant a descriptor");
            int fd = vpn.detachFd();
            String device = Objects.requireNonNull(fdLink(fd));
            require(Mobile.startTun(fd, handler, "lwip", VPN_ADDRESS + "/30", "", OPTIONS),
                "JNI did not attach the VPN descriptor");
            require(!device.equals(fdLink(fd)), "JNI did not consume the passed descriptor");
            require(descriptorCount(device) == 1, "Core must hold one active duplicate");
            awaitActiveVpn();
            return device;
        }
    }

    private void rejectReplacement() throws Exception {
        File file = File.createTempFile("not-a-tun", ".txt", getCacheDir());
        try (ParcelFileDescriptor descriptor =
            ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)) {
            int fd = descriptor.detachFd();
            String fileLink = Objects.requireNonNull(fdLink(fd));
            require(!Mobile.startTun(fd, new Handler(), "lwip", VPN_ADDRESS + "/30", "", OPTIONS),
                "JNI accepted a regular file as a VPN device");
            require(!fileLink.equals(fdLink(fd)), "failed start leaked the passed descriptor");
        } finally {
            require(file.delete(), "could not delete the fixture descriptor file");
        }
    }

    private void assertStopped(String device) throws Exception {
        require(descriptorCount(device) == 0, "stop left a TUN descriptor open");
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        for (int attempt = 0; attempt < 50; attempt++) {
            boolean hasVpn = false;
            for (Network network : manager.getAllNetworks()) {
                NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
                hasVpn |= capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            }
            if (!hasVpn) {
                return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("Android retained the VPN network after stop");
    }

    private void awaitActiveVpn() throws InterruptedException {
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        for (int attempt = 0; attempt < 50; attempt++) {
            NetworkCapabilities capabilities =
                manager.getNetworkCapabilities(manager.getActiveNetwork());
            if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("Android did not activate the fixture VPN route");
    }

    private static String fdLink(int fd) throws ErrnoException {
        try {
            return Os.readlink("/proc/self/fd/" + fd);
        } catch (ErrnoException error) {
            if (error.errno != OsConstants.ENOENT) {
                throw error;
            }
            return null;
        }
    }

    private static int descriptorCount(String device) throws ErrnoException {
        int count = 0;
        String[] entries = Objects.requireNonNull(new File("/proc/self/fd").list());
        for (String entry : entries) {
            if (device.equals(fdLink(Integer.parseInt(entry)))) {
                count++;
            }
        }
        return count;
    }

    private static void tcpEcho() throws IOException {
        try (Socket connection = new Socket()) {
            connection.connect(new InetSocketAddress(PEER_ADDRESS, PEER_PORT), 3000);
            connection.setSoTimeout(3000);
            connection.getOutputStream().write(PAYLOAD);
            byte[] echoed = new byte[PAYLOAD.length];
            new DataInputStream(connection.getInputStream()).readFully(echoed);
            require(Arrays.equals(PAYLOAD, echoed), "TCP payload changed");
        }
    }

    private static void udpEcho() throws IOException {
        try (DatagramSocket connection = new DatagramSocket()) {
            connection.connect(new InetSocketAddress(PEER_ADDRESS, PEER_PORT));
            connection.setSoTimeout(3000);
            connection.send(new DatagramPacket(PAYLOAD, PAYLOAD.length));
            byte[] echoed = new byte[PAYLOAD.length + 1];
            DatagramPacket reply = new DatagramPacket(echoed, echoed.length);
            connection.receive(reply);
            require(Arrays.equals(PAYLOAD, Arrays.copyOf(echoed, reply.getLength())), "UDP payload changed");
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void report(ResultReceiver receiver, int status, String message) {
        Log.i(TAG, message);
        Bundle data = new Bundle();
        data.putString("message", message);
        receiver.send(status, data);
    }

    public final class Handler implements Mobile.TunHandler {
        final AtomicInteger protectedSockets = new AtomicInteger();
        final AtomicInteger denied = new AtomicInteger();
        volatile boolean allowProtection = true;

        @Override
        public boolean protect(int fd) {
            boolean protectedSocket = allowProtection && FixtureVpnService.this.protect(fd);
            (protectedSocket ? protectedSockets : denied).incrementAndGet();
            return protectedSocket;
        }

        @Override
        public int resolveUid(int protocol, String local, String remote) {
            return -1;
        }

        @Override
        public String resolvePackage(int uid) {
            return "";
        }
    }
}
