ThisBuild / scalaVersion := "2.13.16"
ThisBuild / organization := "io.github.a-shannon"
ThisBuild / version      := "1.0.0"

lazy val root = (project in file("."))
  .settings(
    name := "ergo-trustless-oracle-pool",
    libraryDependencies ++= Seq(
      "org.scorexfoundation" %% "sigma-state" % "6.0.3",
      "org.scalatest"        %% "scalatest"   % "3.2.20" % Test
    ),
    scalacOptions ++= Seq("-deprecation", "-feature", "-unchecked"),
    Test / parallelExecution := false,
    Test / fork              := false
  )
