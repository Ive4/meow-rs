package com.follow.clash.core.rust;

public final class Mobile {
    static {
        System.loadLibrary("flclash_rust");
    }

    private Mobile() {}

    public interface ResultHandler {
        void onResult(byte[] result);
    }

    public interface TunHandler {
        boolean protect(int fd);
        int resolveUid(int protocol, String local, String remote);
        String resolvePackage(int uid);
    }

    public static native void quickSetup(String init, String setup, ResultHandler result);
    public static native boolean startTun(int fd, TunHandler handler, String stack,
        String address, String dns, String options);
    public static native void stopTun();
}
