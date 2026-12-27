//go:build !race

package daemon

// raceDetector says whether the tests were built with -race.
const raceDetector = false
