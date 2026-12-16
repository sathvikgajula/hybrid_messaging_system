pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
        // Official Google Cloud mirror of Maven Central (fallback when repo.maven.apache.org
        // rate-limits or drops GitHub Actions AWS us-east-1 connections).
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2") }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2") }
    }
}

rootProject.name = "SealedMobileAndroid"
include(":app")
