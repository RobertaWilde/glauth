//go:build !race

package identity

// raceDetectorEnabled is true only in builds compiled with the race detector.
const raceDetectorEnabled = false
