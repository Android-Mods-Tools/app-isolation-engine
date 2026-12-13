import com.android.build.api.dsl.LibraryExtension

plugins {
    alias(libs.plugins.agp.lib) apply false
}

fun String.execute(currentWorkingDir: File = file("./")): String =
    providers.exec {
        workingDir = currentWorkingDir
        commandLine = split("\\s".toRegex())
    }.standardOutput.asText.get().trim()

val gitCommitCount = "git rev-list HEAD --count".execute().toInt()
val gitCommitHash = "git rev-parse --verify --short HEAD".execute()

// Shared with the subprojects, which read these back via `rootProject.extra[...]`.
// (The `val x by extra(...)` delegate syntax is deprecated and removed in Gradle 10.)
fun <T : Any> exported(name: String, value: T): T {
    extra[name] = value
    return value
}

val moduleId = exported("moduleId", "onyxzygisk")
val moduleName = exported("moduleName", "OnyxZygisk")
// Keep release archives distinguishable from earlier hot-plug builds so
// root-manager/WebView caches cannot accidentally reuse an older binary.
val verName = exported("verName", "v1.09-isolation.1")
val verCode = exported("verCode", 400)
val commitHash = exported("commitHash", gitCommitHash)
val minAPatchVersion = exported("minAPatchVersion", 10762)
val minKsuVersion = exported("minKsuVersion", 10940)
val minKsudVersion = exported("minKsudVersion", 11425)
val maxKsuVersion = exported("maxKsuVersion", 30000)
val minMagiskVersion = exported("minMagiskVersion", 26402)
val workDirectory = exported("workDirectory", "/data/adb/onyxzygisk")

val androidMinSdkVersion = exported("androidMinSdkVersion", 26)
val androidTargetSdkVersion = exported("androidTargetSdkVersion", 37)
val androidCompileSdkVersion = exported("androidCompileSdkVersion", 37)
val androidBuildToolsVersion = exported("androidBuildToolsVersion", "37.0.0")
// Don't update NDK unless after careful and detailed tests,
// as explained in https://github.com/JingMatrix/NeoZygisk/pull/36
val androidCompileNdkVersion = exported("androidCompileNdkVersion", "27.2.12479018")
val androidSourceCompatibility = exported("androidSourceCompatibility", JavaVersion.VERSION_21)
val androidTargetCompatibility = exported("androidTargetCompatibility", JavaVersion.VERSION_21)

tasks.register("Delete", Delete::class) {
    delete(rootProject.layout.buildDirectory)
}

fun Project.configureBaseExtension() {
    extensions.findByType(LibraryExtension::class)?.run {
        namespace = "org.matrix.zygisk"
        compileSdk = androidCompileSdkVersion
        ndkVersion = androidCompileNdkVersion
        buildToolsVersion = androidBuildToolsVersion

        defaultConfig {
            minSdk = androidMinSdkVersion
        }

        lint {
            abortOnError = true
        }
    }
}

subprojects {
    plugins.withId("com.android.library") {
        configureBaseExtension()
    }
}
