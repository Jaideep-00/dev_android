-keep class com.devchat.android.AndroidKeystoreVault { *; }
-keep class com.devchat.android.DevChatAndroidBridge { *; }
-keepclasseswithmembers class com.devchat.android.DevChatAndroidBridge {
    native <methods>;
}
