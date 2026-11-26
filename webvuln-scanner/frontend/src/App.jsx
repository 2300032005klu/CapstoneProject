import React from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import Login from './pages/Login'
import Register from './pages/Register'
import Dashboard from './pages/Dashboard'
import NewScan from './pages/NewScan'
import ScanDetails from './pages/ScanDetails'
import ScanHistory from './pages/ScanHistory'
import Settings from './pages/Settings'
import Evaluation from './pages/Evaluation'
import Demo from './pages/Demo'
import ProtectedRoute from './components/ProtectedRoute'
import { AdminProtectedRoute } from './components/ProtectedRoute'
import Admin from './pages/Admin'
import GoogleCallback from './pages/GoogleCallback'
import Contact from './pages/Contact'
import Landing from './pages/Landing'

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route path="/oauth/callback" element={<GoogleCallback />} />
      <Route path="/evaluation" element={<ProtectedRoute><Evaluation /></ProtectedRoute>} />
      <Route path="/admin" element={<AdminProtectedRoute><Admin /></AdminProtectedRoute>} />
      <Route path="/demo" element={<ProtectedRoute><Demo /></ProtectedRoute>} />
      <Route path="/reports" element={<ProtectedRoute><ScanHistory key="reports" reportsOnly /></ProtectedRoute>} />

      <Route
        path="/dashboard"
        element={
          <ProtectedRoute>
            <Dashboard />
          </ProtectedRoute>
        }
      />
      <Route
        path="/scans/new"
        element={
          <ProtectedRoute>
            <NewScan />
          </ProtectedRoute>
        }
      />
      <Route
        path="/scans/:id"
        element={
          <ProtectedRoute>
            <ScanDetails />
          </ProtectedRoute>
        }
      />
      <Route
        path="/scans"
        element={
          <ProtectedRoute>
            <ScanHistory />
          </ProtectedRoute>
        }
      />
      <Route
        path="/settings"
        element={
          <ProtectedRoute>
            <Settings />
          </ProtectedRoute>
        }
      />
      <Route
        path="/contact"
        element={
          <ProtectedRoute>
            <Contact />
          </ProtectedRoute>
        }
      />
      <Route path="/" element={<Landing />} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  )
}
