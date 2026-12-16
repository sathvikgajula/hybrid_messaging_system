pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
        // Official Google Cloud mirror of Maven Central, strictly scoped away from
        // com.android.* / androidx.* so Google Android artifacts resolve only from google().
        maven {
            url = uri("https://maven-central.storage-download.googleapis.com/maven2")
            content {
                excludeGroupByRegex("com\\.android.*")
                excludeGroupByRegex("androidx.*")
            }
        }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://maven-central.storage-download.googleapis.com/maven2")
            content {
                excludeGroupByRegex("com\\.android.*")
                excludeGroupByRegex("androidx.*")
            }
        }
    }
}

rootProject.name = "SealedMobileAndroid"
include(":app")
