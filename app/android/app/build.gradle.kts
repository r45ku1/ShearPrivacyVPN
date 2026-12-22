import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// Release packs are signed with the offline Shear Privacy VPN release key. Never the
// debug key. app/android/key.properties (gitignored, never committed) names the keystore, its
// alias and the file that holds its password:
//   storeFile=<path to shear-privacy-vpn-release.jks>
//   storePasswordFile=<path to its .pass file>     (the same password opens the key)
//   keyAlias=shear-privacy-vpn
val keyPropertiesFile = rootProject.file("key.properties")
val keyProperties = Properties()
val hasReleaseKey = keyPropertiesFile.exists()
if (hasReleaseKey) {
    keyPropertiesFile.inputStream().use { stream -> keyProperties.load(stream) }
}
val releasePassword: String? = keyProperties.getProperty("storePasswordFile")?.let { file(it).readText().trim() }

android {
    namespace = "digital.shear.shear_privacy_vpn"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "digital.shear.shear_privacy_vpn"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        create("release") {
            if (hasReleaseKey) {
                storeFile = file(keyProperties.getProperty("storeFile") ?: "")
                storePassword = releasePassword
                keyAlias = keyProperties.getProperty("keyAlias")
                keyPassword = releasePassword
            }
        }
    }

    buildTypes {
        release {
            if (hasReleaseKey) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
}

gradle.taskGraph.whenReady {
    val releasing = allTasks.any { task ->
        val name = task.name
        name.contains("Release", ignoreCase = true) &&
            (name.startsWith("assemble") || name.startsWith("bundle") || name.contains("Package", ignoreCase = true))
    }
    if (releasing && !hasReleaseKey) {
        throw GradleException(
            "Missing app/android/key.properties. A release build refuses the debug key. " +
                "Name storeFile, storePasswordFile and keyAlias=shear-privacy-vpn for the offline release keystore."
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    // Ed25519, X25519, ChaCha20-Poly1305, HKDF. MIT licence: see ../THIRD_PARTY.md.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    testImplementation("junit:junit:4.13.2")
}

// The JVM unit tests read the repo's own vectors and catalog (tests/vectors, spv/nodes.json).
tasks.withType<Test>().configureEach {
    systemProperty("spv.repo", rootProject.projectDir.resolve("../..").canonicalPath)
}
